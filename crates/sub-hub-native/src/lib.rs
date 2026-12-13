use axum::{
    Router,
    body::Body,
    extract::State,
    http::{Request, Response, StatusCode, header, uri::Authority},
};
use std::{
    error::Error,
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Instant,
};
use sub_hub_http::{
    AccessTokens, Application, CorsOrigins, HopHeaderBag, HttpRequest, HttpResponse, RemoteAdapter,
    RemoteAttempt, RemoteFetchError, RemoteResponse, SelfHosts, append_hop_chunk,
    canonicalize_inbound_host, complete_https_hop, outbound_request_headers, request_origin,
};
mod console;
mod public_destination;

use public_destination::is_allowed_destination;

const DEFAULT_BIND_ADDRESS: &str = "127.0.0.1:25500";

#[derive(Clone)]
pub struct NativeConfig {
    bind_address: SocketAddr,
    self_hosts: SelfHosts,
    access_tokens: AccessTokens,
    cors_origins: CorsOrigins,
    console_root: Option<PathBuf>,
}

impl NativeConfig {
    /// Reads `SUB_HUB_BIND`, `SUB_HUB_SELF_HOSTS`, optional `SUB_HUB_ACCESS_TOKEN`,
    /// optional `SUB_HUB_CORS_ORIGINS`, and optional `SUB_HUB_CONSOLE_ROOT`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a value is not Unicode or does not satisfy
    /// [`SelfHosts::parse_optional`], [`AccessTokens::parse_optional`],
    /// [`CorsOrigins::parse_optional`], or a readable console directory, or when a
    /// non-loopback bind has an empty host set or an empty token set.
    pub fn from_environment() -> Result<Self, ConfigError> {
        let bind_address = unicode_environment_value("SUB_HUB_BIND")?;
        let self_hosts = unicode_environment_value("SUB_HUB_SELF_HOSTS")?;
        let access_token = unicode_environment_value("SUB_HUB_ACCESS_TOKEN")?;
        let cors_origins = unicode_environment_value("SUB_HUB_CORS_ORIGINS")?;
        let console_root = unicode_environment_value("SUB_HUB_CONSOLE_ROOT")?;
        Self::from_environment_parts(
            bind_address.as_deref(),
            self_hosts.as_deref(),
            access_token.as_deref(),
            cors_origins.as_deref(),
        )?
        .with_console_root_value(console_root.as_deref())
    }

    /// Sets `SUB_HUB_CONSOLE_ROOT`. `None` leaves the Conversion Service as the only surface.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a present value is not a readable directory.
    fn with_console_root_value(mut self, raw: Option<&str>) -> Result<Self, ConfigError> {
        self.console_root = console::parse_console_root(raw).map_err(|()| ConfigError)?;
        Ok(self)
    }

    fn from_environment_parts(
        bind_address: Option<&str>,
        self_hosts: Option<&str>,
        access_token: Option<&str>,
        cors_origins: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let bind_address: SocketAddr = bind_address
            .unwrap_or(DEFAULT_BIND_ADDRESS)
            .parse()
            .map_err(|_| ConfigError)?;
        let config = Self {
            bind_address,
            self_hosts: SelfHosts::parse_optional(self_hosts).map_err(|_| ConfigError)?,
            access_tokens: AccessTokens::parse_optional(access_token).map_err(|_| ConfigError)?,
            cors_origins: CorsOrigins::parse_optional(cors_origins).map_err(|_| ConfigError)?,
            console_root: None,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !self.bind_address.ip().is_loopback()
            && (self.self_hosts.is_empty() || self.access_tokens.is_empty())
        {
            return Err(ConfigError);
        }
        Ok(())
    }

    #[must_use]
    pub const fn bind_address(&self) -> SocketAddr {
        self.bind_address
    }

    #[must_use]
    pub fn self_hosts(&self) -> &[String] {
        self.self_hosts.as_slice()
    }

    #[must_use]
    pub fn access_tokens(&self) -> &AccessTokens {
        &self.access_tokens
    }

    #[must_use]
    pub fn cors_origins(&self) -> &CorsOrigins {
        &self.cors_origins
    }

    #[must_use]
    pub fn console_root(&self) -> Option<&Path> {
        self.console_root.as_deref()
    }
}

impl fmt::Debug for NativeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeConfig")
            .field("bind_address", &self.bind_address)
            .field("self_host_count", &self.self_hosts.as_slice().len())
            .field("access_tokens_configured", &!self.access_tokens.is_empty())
            .field("cors_origins_configured", &!self.cors_origins.is_empty())
            .field("console_root_configured", &self.console_root.is_some())
            .finish()
    }
}

/// A deliberately detail-free native deployment configuration error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError;

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid native host configuration")
    }
}

impl std::error::Error for ConfigError {}

/// A secret-safe native HTTP service error.
pub struct RunError;

impl fmt::Debug for RunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("native HTTP service failed")
    }
}

impl std::error::Error for RunError {}

impl From<std::io::Error> for RunError {
    fn from(_: std::io::Error) -> Self {
        Self
    }
}

/// The production single-hop HTTPS adapter used by the host-neutral broker.
pub struct NativeRemoteAdapter {
    clock_origin: Instant,
    client: Option<reqwest::Client>,
}

impl NativeRemoteAdapter {
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self::with_resolver(SystemResolver)
    }

    /// Supplies an alternate DNS boundary, primarily for deterministic conformance tests.
    #[must_use]
    pub fn with_resolver<R>(resolver: R) -> Self
    where
        R: DestinationResolver + 'static,
    {
        let resolver: Arc<dyn DestinationResolver> = Arc::new(resolver);
        Self {
            clock_origin: Instant::now(),
            client: shared_https_client(resolver),
        }
    }
}

impl fmt::Debug for NativeRemoteAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeRemoteAdapter")
            .finish_non_exhaustive()
    }
}

impl RemoteAdapter for NativeRemoteAdapter {
    type FetchFuture<'a> =
        Pin<Box<dyn Future<Output = Result<RemoteResponse, RemoteFetchError>> + Send + 'a>>;

    fn monotonic_millis(&self) -> u64 {
        u64::try_from(self.clock_origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn fetch_once(&self, attempt: RemoteAttempt) -> Self::FetchFuture<'_> {
        let remaining_millis = attempt
            .deadline_millis()
            .checked_sub(self.monotonic_millis());
        let client = self.client.clone();
        Box::pin(async move {
            let Some(remaining_millis) = remaining_millis.filter(|remaining| *remaining > 0) else {
                return Err(RemoteFetchError::Timeout);
            };
            let Some(client) = client else {
                return Err(RemoteFetchError::Failure);
            };
            tokio::time::timeout(
                std::time::Duration::from_millis(remaining_millis),
                fetch_under_deadline(&client, attempt),
            )
            .await
            .unwrap_or(Err(RemoteFetchError::Timeout))
        })
    }
}

/// Resolves one HTTPS authority without making any destination-policy decision.
///
/// [`NativeRemoteAdapter`] calls this from its shared client at connect time.
pub trait DestinationResolver: Send + Sync {
    /// Resolves `hostname` for the lookup `port`.
    ///
    /// The shared client passes port `0`. Returned ports of `0` let the connector apply the URL port.
    fn resolve<'a>(
        &'a self,
        hostname: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>>;
}

struct SystemResolver;

impl DestinationResolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        hostname: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        Box::pin(async move {
            tokio::net::lookup_host((hostname, port))
                .await
                .map(std::iter::Iterator::collect)
        })
    }
}

struct PublicDestinationResolver {
    inner: Arc<dyn DestinationResolver>,
}

impl reqwest::dns::Resolve for PublicDestinationResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let inner = Arc::clone(&self.inner);
        let hostname = name.as_str().to_owned();
        Box::pin(async move {
            let resolved = inner
                .resolve(&hostname, 0)
                .await
                .map_err(|_| NameResolutionFailed)?;
            let addresses = accepted_socket_addrs(resolved)?;
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Debug)]
struct NameResolutionFailed;

impl fmt::Display for NameResolutionFailed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("name resolution failed")
    }
}

impl Error for NameResolutionFailed {}

#[derive(Debug)]
struct DestinationRejected;

impl fmt::Display for DestinationRejected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("destination address rejected")
    }
}

impl Error for DestinationRejected {}

fn accepted_socket_addrs(
    resolved: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, DestinationRejected> {
    let mut addresses = Vec::with_capacity(resolved.len());
    for mut address in resolved {
        // Hyper keeps a non-zero resolver port when the URL has no explicit port.
        address.set_port(0);
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    // Native adapter step: refuse operator-local / CGNAT / non-unicast answers after DNS.
    // Lexical outbound accept already ran; Worker does not resolve addresses here.
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| !is_allowed_destination(address.ip()))
    {
        return Err(DestinationRejected);
    }
    Ok(addresses)
}

/// IP literals never reach `Resolve`. Hyper connects to them directly.
fn literal_destination_rejected(host: &str) -> bool {
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    literal
        .parse::<IpAddr>()
        .is_ok_and(|address| !is_allowed_destination(address))
}

async fn fetch_under_deadline(
    client: &reqwest::Client,
    attempt: RemoteAttempt,
) -> Result<RemoteResponse, RemoteFetchError> {
    let url = attempt.destination().clone();
    let host = url.host_str().ok_or(RemoteFetchError::Failure)?;
    if literal_destination_rejected(host) {
        return Err(RemoteFetchError::Failure);
    }
    let mut request = client.get(url);
    for (name, value) in outbound_request_headers() {
        request = request.header(name, value);
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| RemoteFetchError::Failure)?;

    let headers = HopHeaderBag::from_lookup(|name| Ok(response.headers().get_all(name)))?;
    complete_https_hop(
        response.status(),
        headers,
        attempt.capture_subscription_user_info(),
        attempt.max_body_bytes(),
        |max_body_bytes| async move {
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| RemoteFetchError::Failure)?
            {
                append_hop_chunk(&mut body, &chunk, max_body_bytes)?;
            }
            Ok(body)
        },
    )
    .await
}

fn shared_https_client(resolver: Arc<dyn DestinationResolver>) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .tls_built_in_webpki_certs(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .http1_only()
        .http1_allow_obsolete_multiline_headers_in_responses(false)
        .http1_allow_spaces_after_header_name_in_responses(false)
        .http1_ignore_invalid_headers_in_responses(false)
        .dns_resolver(Arc::new(PublicDestinationResolver { inner: resolver }))
        .build()
        .ok()
}

pub fn build_router(application: Application<NativeRemoteAdapter>) -> Router {
    build_router_with_console(application, None)
}

/// Same as [`build_router`], optionally serving a prebuilt Web Console directory
/// after application 404s on GET/HEAD.
pub fn build_router_with_console(
    application: Application<NativeRemoteAdapter>,
    console_root: Option<PathBuf>,
) -> Router {
    Router::new()
        .fallback(handle_request)
        .with_state(Arc::new(NativeState {
            application,
            console_root,
        }))
}

/// Binds and serves until the runtime stops the task.
///
/// # Errors
///
/// Returns [`RunError`] if binding or serving fails.
pub async fn serve(config: NativeConfig) -> Result<(), RunError> {
    if config.access_tokens.is_empty() {
        eprintln!("sub-hub-native: SUB_HUB_ACCESS_TOKEN is unset; GET /sub is anonymous");
    }
    if config.console_root.is_some() {
        eprintln!("sub-hub-native: serving Web Console from SUB_HUB_CONSOLE_ROOT");
    }
    let application = Application::new(NativeRemoteAdapter::new(), config.self_hosts)
        .with_access_tokens(config.access_tokens)
        .with_cors_origins(config.cors_origins);
    let listener = tokio::net::TcpListener::bind(config.bind_address).await?;
    axum::serve(
        listener,
        build_router_with_console(application, config.console_root),
    )
    .await?;
    Ok(())
}

struct NativeState {
    application: Application<NativeRemoteAdapter>,
    console_root: Option<PathBuf>,
}

async fn handle_request(
    State(state): State<Arc<NativeState>>,
    request: Request<Body>,
) -> Response<Body> {
    let method = request.method().clone();
    let Some(inbound_host) = one_host_header(request.headers()) else {
        return into_axum_response(HttpResponse::invalid_request().with_method(&method));
    };
    let path = request.uri().path().to_owned();
    let raw_query = request.uri().query().map(str::to_owned);
    let origin = request_origin(request.headers());
    let shared_response = state
        .application
        .handle(
            HttpRequest::new_with_inbound_host(
                method.clone(),
                &path,
                raw_query.as_deref(),
                &inbound_host,
            )
            .with_origin(origin.as_deref()),
        )
        .await;

    if shared_response.status() == StatusCode::NOT_FOUND
        && let Some(root) = state.console_root.as_deref()
        && let Some(static_response) = console::static_response(root, &path, &method)
    {
        return static_response;
    }

    into_axum_response(shared_response)
}

fn one_host_header(headers: &http::HeaderMap) -> Option<String> {
    let mut values = headers.get_all(header::HOST).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() || raw.contains('@') {
        return None;
    }
    normalize_authority_host(raw)
}

fn normalize_authority_host(raw: &str) -> Option<String> {
    let authority = raw.parse::<Authority>().ok()?;
    let raw_host = authority.host();
    let suffix = authority.as_str().get(raw_host.len()..)?;
    if !suffix.is_empty() && (authority.port_u16().is_none() || authority.port_u16() == Some(0)) {
        return None;
    }

    canonicalize_inbound_host(raw_host)
}

fn into_axum_response(response: HttpResponse) -> Response<Body> {
    let status = response.status();
    let headers = response.headers().clone();
    let mut mapped = Response::new(Body::from(response.into_body()));
    *mapped.status_mut() = status;
    *mapped.headers_mut() = headers;
    mapped
}

fn unicode_environment_value(name: &str) -> Result<Option<String>, ConfigError> {
    std::env::var_os(name)
        .map(|value| value.into_string().map_err(|_| ConfigError))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn resolver_rejects_empty_private_and_mixed_answers() {
        assert!(accepted_socket_addrs(Vec::new()).is_err());
        assert!(accepted_socket_addrs(vec![SocketAddr::from(([127, 0, 0, 1], 443))]).is_err());
        assert!(
            accepted_socket_addrs(vec![
                SocketAddr::from(([8, 8, 8, 8], 443)),
                SocketAddr::from(([127, 0, 0, 1], 443)),
            ])
            .is_err()
        );
        let accepted = accepted_socket_addrs(vec![
            SocketAddr::from(([8, 8, 8, 8], 443)),
            SocketAddr::from(([8, 8, 8, 8], 443)),
            SocketAddr::from(([1, 1, 1, 1], 8443)),
        ])
        .expect("public answers");
        let ips: Vec<_> = accepted.iter().map(SocketAddr::ip).collect();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            ]
        );
    }

    #[test]
    fn ip_literals_that_skip_dns_keep_the_same_destination_policy() {
        assert!(literal_destination_rejected("127.0.0.1"));
        assert!(literal_destination_rejected("[::1]"));
        assert!(literal_destination_rejected("10.1.2.3"));
        assert!(literal_destination_rejected("192.168.0.1"));
        assert!(literal_destination_rejected("[fe80::1]"));
        assert!(!literal_destination_rejected("8.8.8.8"));
        assert!(!literal_destination_rejected("198.18.0.1"));
        assert!(!literal_destination_rejected("[2606:4700:4700::1111]"));
        assert!(!literal_destination_rejected("upstream.example"));
    }

    #[test]
    fn from_environment_loopback_defaults() {
        let config = NativeConfig::from_environment_parts(None, None, None, None)
            .expect("loopback may start without a token");
        assert_eq!(
            config.bind_address(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 25_500)
        );
        assert!(config.self_hosts().is_empty());
        assert!(config.access_tokens().is_empty());
        assert!(config.cors_origins().is_empty());
        assert!(config.console_root().is_none());
    }

    #[test]
    fn from_environment_non_loopback_needs_hosts_and_tokens() {
        assert!(
            NativeConfig::from_environment_parts(Some("0.0.0.0:25500"), None, None, None,).is_err()
        );
        assert!(
            NativeConfig::from_environment_parts(
                Some("0.0.0.0:25500"),
                Some("host.example"),
                None,
                None,
            )
            .is_err()
        );
        assert!(
            NativeConfig::from_environment_parts(
                Some("0.0.0.0:25500"),
                None,
                Some("deployer-token"),
                None,
            )
            .is_err()
        );
        let config = NativeConfig::from_environment_parts(
            Some("0.0.0.0:25500"),
            Some("host.example"),
            Some("deployer-token"),
            None,
        )
        .expect("public bind with tokens");
        assert!(!config.access_tokens().is_empty());
        assert_eq!(config.self_hosts(), ["host.example"]);
    }

    #[test]
    fn from_environment_present_empty_blob_is_fail_closed() {
        for (access_token, cors_origins) in [
            (None, Some("")),
            (None, Some("   ")),
            (None, Some(",")),
            (Some(""), None),
            (Some("   "), None),
            (Some(","), None),
        ] {
            assert!(
                NativeConfig::from_environment_parts(None, None, access_token, cors_origins)
                    .is_err()
            );
        }
    }

    #[test]
    fn from_environment_cors_origin_grammar_and_cap() {
        assert!(
            NativeConfig::from_environment_parts(None, None, None, Some("https://x.example/path"),)
                .is_err()
        );
        assert!(
            NativeConfig::from_environment_parts(
                None,
                None,
                None,
                Some("http://user@example.com"),
            )
            .is_err()
        );
        let ninth = (0..9)
            .map(|index| format!("https://a{index}.example"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(NativeConfig::from_environment_parts(None, None, None, Some(&ninth)).is_err());
        assert!(
            !NativeConfig::from_environment_parts(
                None,
                None,
                None,
                Some("https://console.example"),
            )
            .expect("one origin")
            .cors_origins()
            .is_empty()
        );
    }

    #[test]
    fn console_root_unset_is_absent_and_present_non_directory_fails() {
        let config = NativeConfig::from_environment_parts(None, None, None, None).expect("default");
        assert!(
            config
                .clone()
                .with_console_root_value(None)
                .expect("unset")
                .console_root()
                .is_none()
        );
        assert!(config.clone().with_console_root_value(Some("")).is_err());
        assert!(config.clone().with_console_root_value(Some("   ")).is_err());
        assert!(
            config
                .clone()
                .with_console_root_value(Some("/no/such/sub-hub-console-root"))
                .is_err()
        );

        let crate_dir = env!("CARGO_MANIFEST_DIR");
        let cargo_toml = format!("{crate_dir}/Cargo.toml");
        assert!(
            config
                .clone()
                .with_console_root_value(Some(&cargo_toml))
                .is_err()
        );

        let enabled = config
            .with_console_root_value(Some(crate_dir))
            .expect("directory");
        let configured = enabled.console_root().expect("configured");
        assert!(configured.is_dir());
        assert_eq!(
            configured,
            std::path::Path::new(crate_dir)
                .canonicalize()
                .expect("canonical crate dir")
        );
    }
}
