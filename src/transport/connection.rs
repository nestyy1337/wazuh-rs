use super::Transport;
use crate::{Error, Result, SecretString};
use reqwest::Client;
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
    pub(super) max_response_bytes: usize,
    max_in_flight: usize,
    pub(super) read_retries: usize,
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

impl Transport {
    pub(crate) fn new(
        base: &str,
        options: ConnectionOptions,
        operation_name: fn(&[&str]) -> &'static str,
    ) -> Result<Self> {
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
            // The manager API closes connections after 5 idle seconds. A request
            // sent at that moment is lost, and a write cannot be retried. The
            // indexer allows longer, but shares this setting.
            .pool_idle_timeout(Duration::from_secs(4))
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
            operation_name,
        })
    }
}
