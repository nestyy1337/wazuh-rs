use crate::{
    Error, Result, SecretString,
    error::{Delivery, retry_after},
    http::{HttpResponse, Operation, RequestBody, RequestOptions, ResponseEvent, next_id},
    types::segment,
};
use reqwest::{
    Client, Method,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER},
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use url::Url;

/// Bounded async connections. HTTPS and certificate verification are enabled
/// unless HTTP is explicitly allowed for an isolated local test server.
#[derive(Debug, Clone)]
#[must_use]
pub struct ConnectionOptions {
    timeout: Duration,
    connect_timeout: Duration,
    max_response_bytes: usize,
    max_in_flight: usize,
    read_retries: usize,
    allow_http: bool,
    roots: Vec<Vec<u8>>,
    proxy: Proxy,
}

#[derive(Debug, Clone, Default)]
enum Proxy {
    #[default]
    System,
    Disabled,
    Explicit(SecretString),
}

impl Default for ConnectionOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
            max_response_bytes: 8 * 1024 * 1024,
            max_in_flight: 16,
            read_retries: 2,
            allow_http: false,
            roots: Vec::new(),
            proxy: Proxy::System,
        }
    }
}

impl ConnectionOptions {
    /// Sets the HTTP request timeout (default 30 seconds), not a whole-operation deadline.
    pub fn timeout(mut self, value: Duration) -> Self {
        self.timeout = value;
        self
    }
    pub fn connect_timeout(mut self, value: Duration) -> Self {
        self.connect_timeout = value;
        self
    }
    /// Limits the whole response body, including streamed reads (default 8 MiB).
    pub fn max_response_bytes(mut self, value: usize) -> Self {
        self.max_response_bytes = value;
        self
    }
    /// Limits concurrent requests across clones (default 16).
    /// A raw response holds its permit until consumed or dropped.
    pub fn max_in_flight(mut self, value: usize) -> Self {
        self.max_in_flight = value;
        self
    }
    /// Allows up to five retries for replayable reads (default two), not mutations.
    pub fn read_retries(mut self, value: usize) -> Self {
        self.read_retries = value;
        self
    }
    pub fn allow_http(mut self, value: bool) -> Self {
        self.allow_http = value;
        self
    }
    /// Adds a PEM trust root without disabling certificate verification.
    pub fn root_certificate_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.roots.push(pem.into());
        self
    }

    pub fn proxy(mut self, url: impl Into<String>) -> Self {
        self.proxy = Proxy::Explicit(SecretString::new(url));
        self
    }
    /// Disables proxy discovery as well as any explicit proxy.
    pub fn no_proxy(mut self) -> Self {
        self.proxy = Proxy::Disabled;
        self
    }
}

#[derive(Clone)]
pub(crate) struct Transport {
    client: Client,
    base: Url,
    options: ConnectionOptions,
    permits: Arc<Semaphore>,
}

impl Transport {
    pub(crate) fn base(&self) -> &str {
        self.base.as_str()
    }

    pub(crate) fn new(base: &str, options: ConnectionOptions) -> Result<Self> {
        let mut base =
            Url::parse(base).map_err(|_| Error::invalid("base_url", "is not a valid URL"))?;
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(Error::invalid(
                "base_url",
                "cannot contain credentials, query or fragment",
            ));
        }
        if base.host_str().is_none()
            || !(base.scheme() == "https" || options.allow_http && base.scheme() == "http")
        {
            return Err(Error::invalid(
                "base_url",
                "must use HTTPS unless HTTP is explicitly allowed",
            ));
        }
        for (field, zero) in [
            ("max_in_flight", options.max_in_flight == 0),
            ("max_response_bytes", options.max_response_bytes == 0),
            ("timeout", options.timeout.is_zero()),
            ("connect_timeout", options.connect_timeout.is_zero()),
        ] {
            if zero {
                return Err(Error::invalid(field, "must be positive"));
            }
        }
        if options.read_retries > 5 {
            return Err(Error::invalid("read_retries", "must be at most 5"));
        }
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }

        let mut builder = Client::builder()
            // Another dependency can enable reqwest's native-tls feature.
            .tls_backend_rustls()
            .timeout(options.timeout)
            .connect_timeout(options.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .https_only(!options.allow_http)
            .user_agent(concat!("wazuh-rs/", env!("CARGO_PKG_VERSION")));
        match &options.proxy {
            Proxy::System => {}
            Proxy::Disabled => {
                builder = builder.no_proxy();
            }
            Proxy::Explicit(secret) => {
                let proxy = Url::parse(secret.expose_secret()).map_err(|_| {
                    Error::invalid(
                        "proxy",
                        "must be an HTTP or HTTPS URL without query or fragment",
                    )
                })?;
                if !matches!(proxy.scheme(), "http" | "https")
                    || proxy.host_str().is_none()
                    || proxy.query().is_some()
                    || proxy.fragment().is_some()
                {
                    return Err(Error::invalid(
                        "proxy",
                        "must be an HTTP or HTTPS URL without query or fragment",
                    ));
                }
                builder = builder
                    .no_proxy()
                    .proxy(reqwest::Proxy::all(proxy).map_err(Error::transport)?);
            }
        }
        for pem in &options.roots {
            let certificates =
                reqwest::Certificate::from_pem_bundle(pem).map_err(Error::transport)?;
            if certificates.is_empty() {
                return Err(Error::invalid(
                    "root_certificate_pem",
                    "contains no certificates",
                ));
            }
            for cert in certificates {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(Error::transport)?;
        let permits = Arc::new(Semaphore::new(options.max_in_flight));
        Ok(Self {
            client,
            base,
            options,
            permits,
        })
    }

    fn url(&self, path: &[&str], query: &[(String, String)]) -> Result<Url> {
        let mut url = self.base.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| Error::invalid("base_url", "cannot be used as a base for paths"))?;
            segments.pop_if_empty();
            for part in path {
                segment("path", part)?;
                segments.push(part);
            }
        }
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(key, value)| (key, value)));
        }
        Ok(url)
    }

    pub(crate) fn validate(
        &self,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<()> {
        self.url(path, query)?;
        if let Some(body) = body {
            body.validate()?;
        }
        Ok(())
    }

    /// Only callers that know an operation is replay-safe may enable retries.
    #[expect(
        clippy::too_many_arguments,
        reason = "the request parts and the per-client authentication and options"
    )]
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
        auth: &HeaderValue,
        replay_safe: bool,
        request_options: &RequestOptions,
        operation: Operation,
    ) -> Result<HttpResponse> {
        self.validate(path, query, body)?;
        let url = self.url(path, query)?;
        let operation_name = operation_name(path);
        let retries = if replay_safe {
            self.options.read_retries
        } else {
            0
        };
        for attempt in 0..=retries {
            let delivery = if attempt == 0 {
                Delivery::NotSent
            } else {
                Delivery::Unknown
            };
            let permit = operation
                .run(
                    async {
                        self.permits
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| Error::protocol("connection pool closed"))
                    },
                    delivery,
                )
                .await?;

            let request = self.request(&method, &url, body, auth, request_options);
            #[cfg(feature = "tracing")]
            let started = std::time::Instant::now();
            let request_id = next_id();
            let response = operation
                .run(
                    async { request.send().await.map_err(Error::transport) },
                    Delivery::Unknown,
                )
                .await;
            #[cfg(feature = "tracing")]
            tracing::debug!(target: "wazuh_rs", operation = operation_name, operation_id = operation.id, request_id, method = method.as_str(), attempt, status = response.as_ref().ok().map(|r| r.status().as_u16()), elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), failed = response.is_err(), "HTTP attempt");
            let response = match response {
                Ok(response) => response,
                Err(Error::Transport { source, .. })
                    if attempt < retries && (source.is_connect() || source.is_timeout()) =>
                {
                    drop(permit);
                    backoff(operation, Duration::from_millis(100 * (1 << attempt))).await?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let delay = if response.headers().contains_key(RETRY_AFTER) {
                retry_after(response.headers()).unwrap_or(Duration::MAX)
            } else {
                Duration::from_millis(100 * (1 << attempt))
            };
            if let Some(observer) = &request_options.response_observer {
                observer(ResponseEvent {
                    operation_id: operation.id,
                    request_id,
                    operation: operation_name,
                    method: method.clone(),
                    attempt,
                    response: crate::error::ResponseMetadata {
                        status: response.status(),
                        headers: response.headers().clone(),
                    },
                });
            }
            if attempt < retries
                && matches!(response.status().as_u16(), 429 | 502 | 503 | 504)
                && delay <= Duration::from_secs(5)
            {
                drop(response);
                drop(permit);
                backoff(operation, delay).await?;
                continue;
            }
            return Ok(HttpResponse {
                inner: response,
                _permit: permit,
                limit: self.options.max_response_bytes,
                operation,
                request_id,
                operation_name,
            });
        }
        unreachable!("the final attempt always returns")
    }

    fn request(
        &self,
        method: &Method,
        url: &Url,
        body: Option<RequestBody<'_>>,
        auth: &HeaderValue,
        options: &RequestOptions,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .request(method.clone(), url.clone())
            .headers(options.headers.clone())
            .header(AUTHORIZATION, auth.clone());
        if let Some(timeout) = options.request_timeout {
            request = request.timeout(timeout);
        }
        match body {
            Some(RequestBody::Json(value)) => request.json(value),
            Some(RequestBody::Bytes {
                bytes,
                content_type,
            }) => request
                .header(CONTENT_TYPE, content_type)
                .body(bytes.to_vec()),
            None => request,
        }
    }
}

/// Waits before a retry, within the operation deadline.
async fn backoff(operation: Operation, delay: Duration) -> Result<()> {
    operation
        .run(
            async {
                tokio::time::sleep(delay).await;
                Ok(())
            },
            Delivery::Unknown,
        )
        .await
}

pub(crate) fn bearer(value: &str) -> Result<HeaderValue> {
    if value.is_empty() {
        return Err(Error::invalid("token", "cannot be empty"));
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {value}"))
        .map_err(|_| Error::invalid("token", "is not a valid header value"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) fn basic(username: &str, password: &str) -> Result<HeaderValue> {
    use base64::Engine;
    if username.is_empty() || username.contains(':') {
        return Err(Error::invalid(
            "username",
            "cannot be empty or contain a colon",
        ));
    }
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))
        .map_err(|_| Error::invalid("password", "is not a valid header value"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) struct JsonResponse {
    pub value: Value,
    pub metadata: crate::error::ResponseMetadata,
    pub excerpt: Vec<u8>,
    pub truncated: bool,
}

impl JsonResponse {
    pub(crate) async fn read(response: HttpResponse) -> Result<Self> {
        let metadata = response.metadata();
        let (value, excerpt, truncated) = response.json_with_evidence().await?;
        Ok(Self {
            value,
            metadata,
            excerpt,
            truncated,
        })
    }

    pub(crate) fn decode<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        serde_json::from_value(self.value).map_err(|error| {
            Error::decode_with_body(error, self.metadata, self.excerpt, self.truncated)
        })
    }
}

#[expect(clippy::too_many_lines, reason = "a flat route table")]
fn operation_name(path: &[&str]) -> &'static str {
    match path {
        ["_plugins", "_security", "api", "account"] => "/_plugins/_security/api/account",
        ["_plugins", "_security", "api", "internalusers"] => {
            "/_plugins/_security/api/internalusers"
        }
        ["_plugins", "_security", "api", "internalusers", _] => {
            "/_plugins/_security/api/internalusers/{name}"
        }
        ["_plugins", "_security", "api", "roles"] => "/_plugins/_security/api/roles",
        ["_plugins", "_security", "api", "roles", _] => "/_plugins/_security/api/roles/{name}",
        ["_plugins", "_security", "api", "rolesmapping"] => "/_plugins/_security/api/rolesmapping",
        ["_plugins", "_security", "api", "rolesmapping", _] => {
            "/_plugins/_security/api/rolesmapping/{name}"
        }
        ["security", "user", "authenticate", "run_as"] => "/security/user/authenticate/run_as",
        ["security", "users", "me", "policies"] => "/security/users/me/policies",
        ["agents", "group", _, "restart"] => "/agents/group/{group_id}/restart",
        ["agents", "insert", "quick"] => "/agents/insert/quick",
        ["agents", "node", _, "restart"] => "/agents/node/{node_id}/restart",
        ["agents", "stats", "distinct"] => "/agents/stats/distinct",
        ["agents", "summary", "os"] => "/agents/summary/os",
        ["agents", "summary", "status"] => "/agents/summary/status",
        ["agents", _, "daemons", "stats"] => "/agents/{agent_id}/daemons/stats",
        ["agents", _, "group", "is_sync"] => "/agents/{agent_id}/group/is_sync",
        ["cluster", "analysisd", "reload"] => "/cluster/analysisd/reload",
        ["cluster", "api", "config"] => "/cluster/api/config",
        ["cluster", "configuration", "validation"] => "/cluster/configuration/validation",
        ["cluster", "local", "config"] => "/cluster/local/config",
        ["cluster", "local", "info"] => "/cluster/local/info",
        ["cluster", "ruleset", "synchronization"] => "/cluster/ruleset/synchronization",
        ["cluster", _, "daemons", "stats"] => "/cluster/{node_id}/daemons/stats",
        ["cluster", _, "logs", "summary"] => "/cluster/{node_id}/logs/summary",
        ["cluster", _, "stats", "analysisd"] => "/cluster/{node_id}/stats/analysisd",
        ["cluster", _, "stats", "hourly"] => "/cluster/{node_id}/stats/hourly",
        ["cluster", _, "stats", "remoted"] => "/cluster/{node_id}/stats/remoted",
        ["cluster", _, "stats", "weekly"] => "/cluster/{node_id}/stats/weekly",
        ["experimental", "ciscat", "results"] => "/experimental/ciscat/results",
        ["experimental", "syscollector", "hardware"] => "/experimental/syscollector/hardware",
        ["experimental", "syscollector", "hotfixes"] => "/experimental/syscollector/hotfixes",
        ["experimental", "syscollector", "netaddr"] => "/experimental/syscollector/netaddr",
        ["experimental", "syscollector", "netiface"] => "/experimental/syscollector/netiface",
        ["experimental", "syscollector", "netproto"] => "/experimental/syscollector/netproto",
        ["experimental", "syscollector", "os"] => "/experimental/syscollector/os",
        ["experimental", "syscollector", "packages"] => "/experimental/syscollector/packages",
        ["experimental", "syscollector", "ports"] => "/experimental/syscollector/ports",
        ["experimental", "syscollector", "processes"] => "/experimental/syscollector/processes",
        ["manager", "analysisd", "reload"] => "/manager/analysisd/reload",
        ["manager", "api", "config"] => "/manager/api/config",
        ["manager", "configuration", "validation"] => "/manager/configuration/validation",
        ["manager", "daemons", "stats"] => "/manager/daemons/stats",
        ["manager", "logs", "summary"] => "/manager/logs/summary",
        ["manager", "stats", "analysisd"] => "/manager/stats/analysisd",
        ["manager", "stats", "hourly"] => "/manager/stats/hourly",
        ["manager", "stats", "remoted"] => "/manager/stats/remoted",
        ["manager", "stats", "weekly"] => "/manager/stats/weekly",
        ["manager", "version", "check"] => "/manager/version/check",
        ["security", "roles", _, "policies"] => "/security/roles/{role_id}/policies",
        ["security", "roles", _, "rules"] => "/security/roles/{role_id}/rules",
        ["security", "user", "authenticate"] => "/security/user/authenticate",
        ["security", "user", "revoke"] => "/security/user/revoke",
        ["security", "users", "me"] => "/security/users/me",
        ["security", "users", _, "roles"] => "/security/users/{user_id}/roles",
        ["security", "users", _, "run_as"] => "/security/users/{user_id}/run_as",
        ["_search", "scroll"] => "/_search/scroll",
        ["agents", "group"] => "/agents/group",
        ["agents", "insert"] => "/agents/insert",
        ["agents", "no_group"] => "/agents/no_group",
        ["agents", "outdated"] => "/agents/outdated",
        ["agents", "reconnect"] => "/agents/reconnect",
        ["agents", "restart"] => "/agents/restart",
        ["agents", "summary"] => "/agents/summary",
        ["agents", "uninstall"] => "/agents/uninstall",
        ["agents", "upgrade"] => "/agents/upgrade",
        ["agents", "upgrade_custom"] => "/agents/upgrade_custom",
        ["agents", "upgrade_result"] => "/agents/upgrade_result",
        ["agents", _, "config", _, _] => "/agents/{agent_id}/config/{component}/{configuration}",
        ["agents", _, "group"] => "/agents/{agent_id}/group",
        ["agents", _, "group", _] => "/agents/{agent_id}/group/{group_id}",
        ["agents", _, "key"] => "/agents/{agent_id}/key",
        ["agents", _, "restart"] => "/agents/{agent_id}/restart",
        ["agents", _, "stats", _] => "/agents/{agent_id}/stats/{component}",
        ["ciscat", _, "results"] => "/ciscat/{agent_id}/results",
        ["cluster", "healthcheck"] => "/cluster/healthcheck",
        ["cluster", "nodes"] => "/cluster/nodes",
        ["cluster", "restart"] => "/cluster/restart",
        ["cluster", "status"] => "/cluster/status",
        ["cluster", _, "configuration"] => "/cluster/{node_id}/configuration",
        ["cluster", _, "configuration", _, _] => {
            "/cluster/{node_id}/configuration/{component}/{configuration}"
        }
        ["cluster", _, "info"] => "/cluster/{node_id}/info",
        ["cluster", _, "logs"] => "/cluster/{node_id}/logs",
        ["cluster", _, "stats"] => "/cluster/{node_id}/stats",
        ["cluster", _, "status"] => "/cluster/{node_id}/status",
        ["decoders", "files"] => "/decoders/files",
        ["decoders", "files", _] => "/decoders/files/{filename}",
        ["decoders", "parents"] => "/decoders/parents",
        ["experimental", "rootcheck"] => "/experimental/rootcheck",
        ["experimental", "syscheck"] => "/experimental/syscheck",
        ["groups", _, "agents"] => "/groups/{group_id}/agents",
        ["groups", _, "configuration"] => "/groups/{group_id}/configuration",
        ["groups", _, "files"] => "/groups/{group_id}/files",
        ["groups", _, "files", _] => "/groups/{group_id}/files/{file_name}",
        ["lists", "files"] => "/lists/files",
        ["lists", "files", _] => "/lists/files/{filename}",
        ["logtest", "sessions", _] => "/logtest/sessions/{token}",
        ["manager", "configuration"] => "/manager/configuration",
        ["manager", "configuration", _, _] => "/manager/configuration/{component}/{configuration}",
        ["manager", "info"] => "/manager/info",
        ["manager", "logs"] => "/manager/logs",
        ["manager", "restart"] => "/manager/restart",
        ["manager", "stats"] => "/manager/stats",
        ["manager", "status"] => "/manager/status",
        ["mitre", "groups"] => "/mitre/groups",
        ["mitre", "metadata"] => "/mitre/metadata",
        ["mitre", "mitigations"] => "/mitre/mitigations",
        ["mitre", "references"] => "/mitre/references",
        ["mitre", "software"] => "/mitre/software",
        ["mitre", "tactics"] => "/mitre/tactics",
        ["mitre", "techniques"] => "/mitre/techniques",
        ["overview", "agents"] => "/overview/agents",
        ["rootcheck", _, "last_scan"] => "/rootcheck/{agent_id}/last_scan",
        ["rules", "files"] => "/rules/files",
        ["rules", "files", _] => "/rules/files/{filename}",
        ["rules", "groups"] => "/rules/groups",
        ["rules", "requirement", _] => "/rules/requirement/{requirement}",
        ["sca", _, "checks", _] => "/sca/{agent_id}/checks/{policy_id}",
        ["security", "actions"] => "/security/actions",
        ["security", "config"] => "/security/config",
        ["security", "policies"] => "/security/policies",
        ["security", "policies", _] => "/security/policies/{policy_id}",
        ["security", "resources"] => "/security/resources",
        ["security", "roles"] => "/security/roles",
        ["security", "roles", _] => "/security/roles/{role_id}",
        ["security", "rules"] => "/security/rules",
        ["security", "rules", _] => "/security/rules/{rule_id}",
        ["security", "users"] => "/security/users",
        ["security", "users", _] => "/security/users/{user_id}",
        ["syscheck", _, "last_scan"] => "/syscheck/{agent_id}/last_scan",
        ["syscollector", _, "browser_extensions"] => "/syscollector/{agent_id}/browser_extensions",
        ["syscollector", _, "groups"] => "/syscollector/{agent_id}/groups",
        ["syscollector", _, "hardware"] => "/syscollector/{agent_id}/hardware",
        ["syscollector", _, "hotfixes"] => "/syscollector/{agent_id}/hotfixes",
        ["syscollector", _, "netaddr"] => "/syscollector/{agent_id}/netaddr",
        ["syscollector", _, "netiface"] => "/syscollector/{agent_id}/netiface",
        ["syscollector", _, "netproto"] => "/syscollector/{agent_id}/netproto",
        ["syscollector", _, "os"] => "/syscollector/{agent_id}/os",
        ["syscollector", _, "packages"] => "/syscollector/{agent_id}/packages",
        ["syscollector", _, "ports"] => "/syscollector/{agent_id}/ports",
        ["syscollector", _, "processes"] => "/syscollector/{agent_id}/processes",
        ["syscollector", _, "services"] => "/syscollector/{agent_id}/services",
        ["syscollector", _, "users"] => "/syscollector/{agent_id}/users",
        ["tasks", "status"] => "/tasks/status",
        [_, "_search", "scroll"] => "/{index}/_search/scroll",
        [] => "/",
        ["active-response"] => "/active-response",
        ["agents"] => "/agents",
        ["decoders"] => "/decoders",
        ["events"] => "/events",
        ["groups"] => "/groups",
        ["lists"] => "/lists",
        ["logtest"] => "/logtest",
        ["rootcheck"] => "/rootcheck",
        ["rootcheck", _] => "/rootcheck/{agent_id}",
        ["rules"] => "/rules",
        ["sca", _] => "/sca/{agent_id}",
        ["syscheck"] => "/syscheck",
        ["syscheck", _] => "/syscheck/{agent_id}",
        [_, "_search"] => "/{index}/_search",
        _ => "raw",
    }
}

#[cfg(test)]
mod tests {
    use super::operation_name;

    /// Every typed route in the contract manifests must name itself in
    /// traces and response events rather than falling back to "raw".
    #[test]
    fn typed_routes_have_operation_names() {
        let mut mismatches = Vec::new();
        for manifest in [
            include_str!("../ci/contracts.json"),
            include_str!("../ci/indexer-security-contracts.json"),
        ] {
            let manifest: serde_json::Value = serde_json::from_str(manifest).unwrap();
            for route in manifest["typed"].as_object().unwrap().keys() {
                let template = route.split_once(' ').unwrap().1;
                let path: Vec<&str> = template
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .map(|part| {
                        if part.starts_with('{') {
                            "sample"
                        } else {
                            part
                        }
                    })
                    .collect();
                let name = operation_name(&path);
                if name != template {
                    mismatches.push(format!("{route} -> {name}"));
                }
            }
        }
        assert!(mismatches.is_empty(), "{mismatches:#?}");
    }
}
