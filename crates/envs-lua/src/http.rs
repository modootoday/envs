use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use mlua::{Table, Value};
use ureq::Agent;
use ureq::http::{Method, header::HeaderValue};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{ArrayVec, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::SandboxError;
use crate::secret::{SecretHandle, SecretStore};

const DEFAULT_MAX_REQUEST_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 15;
const DEFAULT_DNS_TIMEOUT_SECS: u64 = 5;
const DEFAULT_MAX_REQUESTS: usize = 32;
const MAX_URL_LEN: usize = 8192;
const MAX_HEADER_COUNT: usize = 64;
const MAX_HEADER_NAME_LEN: usize = 128;
const MAX_HEADER_VALUE_LEN: usize = 8192;
const SECRET_REDACT_MIN_LEN: usize = 4;

const FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

/// Policy governing outbound `host.http` requests from a sandboxed connector script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpPolicy {
    pub allowed_hosts: BTreeSet<String>,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub timeout: Duration,
    pub max_requests: usize,
}

impl Default for HttpPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: BTreeSet::new(),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_requests: DEFAULT_MAX_REQUESTS,
        }
    }
}

impl HttpPolicy {
    /// Creates an HTTP policy pre-populated with validated exact lowercase hostnames.
    ///
    /// # Errors
    /// Returns [`SandboxError::HttpDenied`] if any hostname fails strict validation.
    pub fn with_allowed_hosts<'a, I>(hosts: I) -> Result<Self, SandboxError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut policy = Self::default();
        for host in hosts {
            policy.insert_allowed_host(host)?;
        }
        Ok(policy)
    }

    /// Validates and adds an exact lowercase HTTPS hostname to `allowed_hosts`.
    ///
    /// # Errors
    /// Returns [`SandboxError::HttpDenied`] if the host contains wildcards, ports, schemes,
    /// IP literals, trailing dots, single-label names, or local-only suffixes.
    pub fn allow_host(mut self, host: &str) -> Result<Self, SandboxError> {
        self.insert_allowed_host(host)?;
        Ok(self)
    }

    fn insert_allowed_host(&mut self, host: &str) -> Result<(), SandboxError> {
        let normalized = validate_allowed_hostname(host)?;
        self.allowed_hosts.insert(normalized);
        Ok(())
    }
}

/// Abstracts hostname resolution so SSRF checks run prior to establishing TCP/TLS connections
/// and can be tested deterministically without external DNS.
pub trait DnsResolver: fmt::Debug + Send + Sync {
    /// Resolves `host` and `port` into candidate socket addresses.
    ///
    /// # Errors
    /// Returns [`SandboxError::HttpTransport`] or [`SandboxError::HttpDenied`] on failure.
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SandboxError>;
}

/// Default [`DnsResolver`] backed by `std::net::ToSocketAddrs` with a bounded lookup timeout.
#[derive(Clone, Copy, Debug)]
pub struct SystemDnsResolver {
    timeout: Duration,
}

impl Default for SystemDnsResolver {
    fn default() -> Self {
        Self::with_timeout(Duration::from_secs(DEFAULT_DNS_TIMEOUT_SECS))
    }
}

impl SystemDnsResolver {
    /// Creates a platform DNS resolver enforcing `timeout` per lookup.
    #[must_use]
    pub const fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl DnsResolver for SystemDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SandboxError> {
        let host_owned = host.to_owned();
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("envs-lua-dns".to_owned())
            .spawn(move || {
                let res = (host_owned.as_str(), port)
                    .to_socket_addrs()
                    .map(Iterator::collect::<Vec<SocketAddr>>)
                    .map_err(|e| {
                        SandboxError::HttpTransport(format!("DNS resolution failed: {e}"))
                    });
                let _ = tx.send(res);
            })
            .map_err(|e| SandboxError::HttpTransport(format!("DNS worker spawn failed: {e}")))?;

        match rx.recv_timeout(self.timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(SandboxError::HttpTransport(format!(
                "DNS resolution timed out after {} ms",
                self.timeout.as_millis()
            ))),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(SandboxError::HttpTransport(
                "DNS resolver worker terminated unexpectedly".to_owned(),
            )),
        }
    }
}

/// Fully prepared outbound request after URL validation and in-Rust secret substitution.
pub struct PreparedHttpRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub headers: BTreeMap<String, Zeroizing<String>>,
    pub body: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for PreparedHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedHttpRequest")
            .field("method", &self.method)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.as_ref().map_or(0, |b| b.len()))
            .finish_non_exhaustive()
    }
}

/// Raw HTTP response returned by an [`HttpTransport`] implementation.
#[derive(Clone, Debug)]
pub struct HttpWireResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Redacted HTTP response returned back to the Lua sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponseData {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// Abstracts TLS/HTTP execution so real sockets and mock servers share SSRF, pinning, and redirect guards.
pub trait HttpTransport: fmt::Debug + Send + Sync {
    /// Executes `request` connecting strictly to `resolved_addrs` without following redirects.
    ///
    /// # Errors
    /// Returns [`SandboxError::HttpDenied`] or [`SandboxError::HttpTransport`] on failure.
    fn send(
        &self,
        request: &PreparedHttpRequest,
        resolved_addrs: &[SocketAddr],
        policy: &HttpPolicy,
    ) -> Result<HttpWireResponse, SandboxError>;
}

/// Production [`HttpTransport`] backed by `ureq` + `rustls` (ring) + native OS trust roots.
#[derive(Clone)]
pub struct UreqTransport {
    roots: Arc<Vec<Certificate<'static>>>,
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl UreqTransport {
    /// Builds a transport loading the platform certificate store once at construction.
    #[must_use]
    pub fn new() -> Self {
        let native = rustls_native_certs::load_native_certs();
        let roots = native
            .certs
            .into_iter()
            .map(|der| Certificate::from_der(der.as_ref()).to_owned())
            .collect();
        Self {
            roots: Arc::new(roots),
        }
    }
}

impl fmt::Debug for UreqTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UreqTransport")
            .field("root_cert_count", &self.roots.len())
            .finish()
    }
}

#[derive(Debug)]
struct PinnedResolver {
    expected_host: String,
    expected_port: u16,
    addrs: Vec<SocketAddr>,
}

impl Resolver for PinnedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host_ok = uri
            .host()
            .is_some_and(|h| h.eq_ignore_ascii_case(&self.expected_host));
        let port = uri.port_u16().unwrap_or(443);
        if !host_ok || port != self.expected_port || self.addrs.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        let mut out = ArrayVec::from_fn(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        for addr in &self.addrs {
            if out.try_push(*addr).is_err() {
                break;
            }
        }
        Ok(out)
    }
}

impl HttpTransport for UreqTransport {
    fn send(
        &self,
        request: &PreparedHttpRequest,
        resolved_addrs: &[SocketAddr],
        policy: &HttpPolicy,
    ) -> Result<HttpWireResponse, SandboxError> {
        #[allow(deprecated)]
        let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::Specific(Arc::clone(&self.roots)))
            .unversioned_rustls_crypto_provider(crypto_provider)
            .build();

        let config = Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .timeout_global(Some(policy.timeout))
            .no_delay(true)
            .proxy(None)
            .tls_config(tls)
            .build();

        let resolver = PinnedResolver {
            expected_host: request.host.clone(),
            expected_port: request.port,
            addrs: resolved_addrs.to_vec(),
        };
        let agent = Agent::with_parts(config, DefaultConnector::default(), resolver);

        let method = Method::from_bytes(request.method.as_bytes())
            .map_err(|_| SandboxError::HttpDenied("invalid HTTP method".to_owned()))?;
        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(request.url.as_str());
        for (name, val) in &request.headers {
            let hdr_val = HeaderValue::from_bytes(val.as_bytes()).map_err(|_| {
                SandboxError::HttpDenied("HTTP header value rejected by encoder".to_owned())
            })?;
            builder = builder.header(name.as_str(), hdr_val);
        }

        let body_bytes = request.body.as_deref().map_or(&[][..], Vec::as_slice);
        let http_req = builder
            .body(body_bytes)
            .map_err(|e| SandboxError::HttpTransport(format!("request build failed: {e}")))?;

        let mut response = agent
            .run(http_req)
            .map_err(|e| SandboxError::HttpTransport(format!("request failed: {e}")))?;

        let status = response.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in response.headers() {
            if let Ok(val) = v.to_str() {
                headers.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
            }
        }

        let cap = u64::try_from(policy.max_response_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut body = Zeroizing::new(Vec::new());
        response
            .body_mut()
            .as_reader()
            .take(cap)
            .read_to_end(&mut body)
            .map_err(|e| SandboxError::HttpTransport(format!("response read failed: {e}")))?;
        if body.len() > policy.max_response_bytes {
            return Err(SandboxError::HttpDenied(format!(
                "response body exceeds {} byte limit",
                policy.max_response_bytes
            )));
        }

        Ok(HttpWireResponse {
            status,
            headers,
            body: std::mem::take(&mut *body),
        })
    }
}

pub(crate) struct HttpExecutor {
    policy: HttpPolicy,
    resolver: Arc<dyn DnsResolver>,
    transport: Arc<dyn HttpTransport>,
    secrets: Arc<SecretStore>,
    request_count: AtomicUsize,
}

impl HttpExecutor {
    pub(crate) fn new(
        policy: HttpPolicy,
        resolver: Arc<dyn DnsResolver>,
        transport: Arc<dyn HttpTransport>,
        secrets: Arc<SecretStore>,
    ) -> Self {
        Self {
            policy,
            resolver,
            transport,
            secrets,
            request_count: AtomicUsize::new(0),
        }
    }

    pub(crate) fn reserve_slot(&self) -> Result<(), SandboxError> {
        let prev = self.request_count.fetch_add(1, Ordering::SeqCst);
        if prev >= self.policy.max_requests {
            return Err(SandboxError::HttpDenied(format!(
                "HTTP request budget ({}) exceeded",
                self.policy.max_requests
            )));
        }
        Ok(())
    }

    pub(crate) fn resolve_and_send(
        &self,
        req: &PreparedHttpRequest,
    ) -> Result<HttpWireResponse, SandboxError> {
        let raw_addrs = self
            .resolver
            .resolve(&req.host, req.port)
            .map_err(|err| self.redact_error(err))?;

        let validated_addrs = validate_resolved_addrs(&raw_addrs, &req.host)?;

        self.transport
            .send(req, &validated_addrs, &self.policy)
            .map_err(|err| self.redact_error(err))
    }

    pub(crate) fn finalize_response(
        &self,
        wire: HttpWireResponse,
    ) -> Result<HttpResponseData, SandboxError> {
        let raw_body = Zeroizing::new(wire.body);
        if (300..=399).contains(&wire.status) {
            return Err(SandboxError::HttpDenied(format!(
                "HTTP redirects are forbidden (status {})",
                wire.status
            )));
        }
        if raw_body.len() > self.policy.max_response_bytes {
            return Err(SandboxError::HttpDenied(format!(
                "response body exceeds {} byte limit",
                self.policy.max_response_bytes
            )));
        }

        let mut headers = BTreeMap::new();
        for (k, v) in wire.headers {
            headers.insert(
                k.to_ascii_lowercase(),
                self.secrets.redact(&v, SECRET_REDACT_MIN_LEN),
            );
        }

        let mut raw_owned = raw_body;
        let vec_body = std::mem::take(&mut *raw_owned);
        let body_utf8 = Zeroizing::new(String::from_utf8(vec_body).map_err(|err| {
            let _zero = Zeroizing::new(err.into_bytes());
            SandboxError::HttpTransport("HTTP response body is not UTF-8".to_owned())
        })?);
        let body = self.secrets.redact(&body_utf8, SECRET_REDACT_MIN_LEN);

        Ok(HttpResponseData {
            status: wire.status,
            headers,
            body,
        })
    }

    fn redact_error(&self, err: SandboxError) -> SandboxError {
        match err {
            SandboxError::HttpTransport(msg) => {
                SandboxError::HttpTransport(self.secrets.redact(&msg, SECRET_REDACT_MIN_LEN))
            }
            SandboxError::HttpDenied(msg) => {
                SandboxError::HttpDenied(self.secrets.redact(&msg, SECRET_REDACT_MIN_LEN))
            }
            other => other,
        }
    }
}

fn validate_allowed_hostname(raw: &str) -> Result<String, SandboxError> {
    if raw.is_empty()
        || raw.len() > 253
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || raw.contains(['*', '/', ':', '@', '?', '#', '\\'])
    {
        return Err(SandboxError::HttpDenied(
            "allowed host must be an exact hostname".to_owned(),
        ));
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        return Err(SandboxError::HttpDenied(
            "allowed host cannot start or end with a dot".to_owned(),
        ));
    }
    let normalized = raw.to_ascii_lowercase();
    if normalized.parse::<IpAddr>().is_ok() {
        return Err(SandboxError::HttpDenied(
            "IP literals cannot be added to allowed_hosts".to_owned(),
        ));
    }
    let parsed_host = Host::parse(&normalized)
        .map_err(|_| SandboxError::HttpDenied("invalid allowed hostname".to_owned()))?;
    let Host::Domain(ascii_host) = parsed_host else {
        return Err(SandboxError::HttpDenied(
            "IP literals cannot be added to allowed_hosts".to_owned(),
        ));
    };
    if !ascii_host.contains('.') {
        return Err(SandboxError::HttpDenied(
            "single-label hostnames are forbidden".to_owned(),
        ));
    }
    if is_local_domain(&ascii_host) {
        return Err(SandboxError::HttpDenied(
            "local/internal hostnames are forbidden".to_owned(),
        ));
    }
    for label in ascii_host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(SandboxError::HttpDenied(
                "allowed host contains invalid DNS label".to_owned(),
            ));
        }
    }
    if ascii_host
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(SandboxError::HttpDenied(
            "numeric TLDs are forbidden".to_owned(),
        ));
    }
    Ok(ascii_host)
}

fn is_local_domain(host: &str) -> bool {
    host == "home.arpa"
        || host.ends_with(".home.arpa")
        || matches!(
            host.rsplit('.').next(),
            Some("localhost" | "local" | "internal" | "localdomain" | "onion" | "invalid" | "test")
        )
}

/// Validates an outbound request URL before DNS lookup against `policy`.
///
/// # Errors
/// Returns [`SandboxError::HttpDenied`] if scheme, userinfo, host, port, or allowlist checks fail.
pub(crate) fn validate_request_url(
    raw: &str,
    policy: &HttpPolicy,
) -> Result<(Url, String, u16), SandboxError> {
    if raw.is_empty()
        || raw.len() > MAX_URL_LEN
        || raw.bytes().any(|b| b.is_ascii_control() || b == b'\\')
    {
        return Err(SandboxError::HttpDenied(
            "URL contains invalid or control characters".to_owned(),
        ));
    }
    if let Some(after_scheme) = raw.split("://").nth(1) {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(SandboxError::HttpDenied(
                "URL userinfo is forbidden".to_owned(),
            ));
        }
    }

    let url = Url::parse(raw)
        .map_err(|_| SandboxError::HttpDenied("malformed HTTP request URL".to_owned()))?;
    if url.cannot_be_a_base() || url.scheme() != "https" {
        return Err(SandboxError::HttpDenied(
            "only HTTPS URLs are permitted".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SandboxError::HttpDenied(
            "URL userinfo is forbidden".to_owned(),
        ));
    }
    if url.port().is_some() {
        return Err(SandboxError::HttpDenied(
            "non-default HTTPS ports are forbidden".to_owned(),
        ));
    }

    let Some(Host::Domain(host_domain)) = url.host() else {
        return Err(SandboxError::HttpDenied(
            "IP literals are forbidden in HTTP URLs".to_owned(),
        ));
    };
    let normalized = host_domain.to_ascii_lowercase();
    if normalized.ends_with('.') || is_local_domain(&normalized) {
        return Err(SandboxError::HttpDenied(
            "local or trailing-dot hostnames are forbidden".to_owned(),
        ));
    }
    if !policy.allowed_hosts.contains(&normalized) {
        return Err(SandboxError::HttpDenied(format!(
            "host `{normalized}` is not in allowed_hosts"
        )));
    }

    Ok((url, normalized, 443))
}

fn validate_resolved_addrs(
    addrs: &[SocketAddr],
    expected_host: &str,
) -> Result<Vec<SocketAddr>, SandboxError> {
    if addrs.is_empty() {
        return Err(SandboxError::HttpTransport(format!(
            "DNS returned no addresses for `{expected_host}`"
        )));
    }
    for addr in addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(SandboxError::HttpDenied(format!(
                "resolved IP for `{expected_host}` targets a forbidden address range"
            )));
        }
    }
    Ok(addrs.to_vec())
}

/// Returns `true` when `ip` belongs to loopback, private, link-local, CGNAT, ULA, multicast,
/// reserved, documentation, or tunneling ranges (including IPv4-mapped/compatible/NAT64 forms).
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }

    let s = ip.segments();
    // IPv4-compatible deprecated ::a.b.c.d and RFC 2765 IPv4-translated ::ffff:0:0:0/96
    if (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
    {
        return is_forbidden_ipv4(embedded_ipv4(s[6], s[7]));
    }

    // ULA fc00::/7, link-local fe80::/10, deprecated site-local fec0::/10, SRv6 5f00::/16
    if (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || s[0] == 0x5f00
    {
        return true;
    }

    // Discard 100::/64, documentation 2001:db8::/32 & 3fff::/20, benchmarking 2001:2::/48,
    // ORCHID / ORCHIDv2 2001:10::/28 & 2001:20::/28
    if (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0)
        || (s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x0010 | 0x0020))
    {
        return true;
    }

    // Tunneling prefixes: Teredo 2001:0::/32, 6to4 2002::/16
    if (s[0] == 0x2001 && s[1] == 0) || s[0] == 0x2002 {
        return true;
    }

    // NAT64 local-use 64:ff9b:1::/48 and well-known 64:ff9b::/96 (check embedded IPv4)
    if s[0] == 0x0064 && s[1] == 0xff9b {
        if s[2] == 0x0001 {
            return true;
        }
        if s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
            return is_forbidden_ipv4(embedded_ipv4(s[6], s[7]));
        }
    }

    // ISATAP embedded IPv4 in low 64 bits
    if (s[4] & 0xfcff) == 0 && s[5] == 0x5efe {
        return is_forbidden_ipv4(embedded_ipv4(s[6], s[7]));
    }

    false
}

fn embedded_ipv4(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new(
        u8::try_from(hi >> 8).unwrap_or(0),
        u8::try_from(hi & 0xff).unwrap_or(0),
        u8::try_from(lo >> 8).unwrap_or(0),
        u8::try_from(lo & 0xff).unwrap_or(0),
    )
}

pub(crate) fn prepare_http_request(
    req_table: &Table,
    policy: &HttpPolicy,
    secrets: &SecretStore,
    max_depth: usize,
    max_nodes: usize,
) -> Result<PreparedHttpRequest, SandboxError> {
    let raw_url: String = req_table
        .get("url")
        .map_err(|_| SandboxError::HttpDenied("http request requires string `url`".to_owned()))?;
    let (url, host, port) = validate_request_url(&raw_url, policy)?;

    let raw_method: Option<String> = req_table
        .get("method")
        .map_err(|_| SandboxError::HttpDenied("http `method` must be a string".to_owned()))?;
    let method = raw_method.map_or_else(|| "GET".to_owned(), |m| m.to_ascii_uppercase());
    if !ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(SandboxError::HttpDenied(format!(
            "HTTP method `{method}` is not allowed"
        )));
    }

    let mut headers = BTreeMap::new();
    let raw_headers: Option<Table> = req_table
        .get("headers")
        .map_err(|_| SandboxError::HttpDenied("http `headers` must be a table".to_owned()))?;
    if let Some(hdr_tbl) = raw_headers {
        parse_headers(&hdr_tbl, secrets, &mut headers)?;
    }

    let raw_body: Value = req_table
        .get("body")
        .map_err(|_| SandboxError::HttpDenied("failed to read `body`".to_owned()))?;
    let raw_json: Value = req_table
        .get("json")
        .map_err(|_| SandboxError::HttpDenied("failed to read `json`".to_owned()))?;

    let body = match (&raw_body, &raw_json) {
        (Value::Nil, Value::Nil) => None,
        (Value::String(s), Value::Nil) => {
            let tmpl = s
                .to_str()
                .map_err(|_| SandboxError::HttpDenied("request `body` must be UTF-8".to_owned()))?;
            let rendered = substitute_secret_placeholders(&tmpl, secrets, false)?;
            if rendered.len() > policy.max_request_bytes {
                return Err(SandboxError::HttpDenied(format!(
                    "request body exceeds {} byte limit",
                    policy.max_request_bytes
                )));
            }
            Some(Zeroizing::new(Vec::from(rendered.as_bytes())))
        }
        (Value::UserData(ud), Value::Nil) if ud.is::<SecretHandle>() => {
            let handle = ud
                .borrow::<SecretHandle>()
                .map_err(|_| SandboxError::Runtime("invalid SecretRef handle".to_owned()))?;
            let bytes = secrets.get_by_handle(&handle)?;
            if bytes.len() > policy.max_request_bytes {
                return Err(SandboxError::HttpDenied(format!(
                    "request body exceeds {} byte limit",
                    policy.max_request_bytes
                )));
            }
            Some(Zeroizing::new(bytes.to_vec()))
        }
        (Value::Nil, json_val) => {
            let encoded = encode_lua_json(
                json_val,
                secrets,
                max_depth,
                max_nodes,
                policy.max_request_bytes,
            )?;
            if !headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                headers.insert(
                    "content-type".to_owned(),
                    Zeroizing::new("application/json".to_owned()),
                );
            }
            Some(encoded)
        }
        (_, Value::Nil) => {
            return Err(SandboxError::HttpDenied(
                "http `body` must be a string or SecretRef".to_owned(),
            ));
        }
        _ => {
            return Err(SandboxError::HttpDenied(
                "cannot specify both `body` and `json`".to_owned(),
            ));
        }
    };

    if matches!(method.as_str(), "GET" | "HEAD") && body.is_some() {
        return Err(SandboxError::HttpDenied(format!(
            "HTTP {method} requests cannot include a body"
        )));
    }

    Ok(PreparedHttpRequest {
        method,
        url: url.into(),
        host,
        port,
        headers,
        body,
    })
}

fn parse_headers(
    tbl: &Table,
    secrets: &SecretStore,
    out: &mut BTreeMap<String, Zeroizing<String>>,
) -> Result<(), SandboxError> {
    for pair in tbl.pairs::<Value, Value>() {
        if out.len() >= MAX_HEADER_COUNT {
            return Err(SandboxError::HttpDenied(format!(
                "HTTP request exceeds {MAX_HEADER_COUNT} header limit"
            )));
        }
        let (k, v) = pair.map_err(|e| SandboxError::HttpDenied(e.to_string()))?;
        let Value::String(k_str) = k else {
            return Err(SandboxError::HttpDenied(
                "HTTP header names must be strings".to_owned(),
            ));
        };
        let key_raw = k_str
            .to_str()
            .map_err(|_| SandboxError::HttpDenied("HTTP header name must be UTF-8".to_owned()))?;
        let normalized_name = validate_header_name(&key_raw)?;

        let val_rendered = match v {
            Value::String(v_str) => {
                let raw_val = v_str.to_str().map_err(|_| {
                    SandboxError::HttpDenied("HTTP header value must be UTF-8".to_owned())
                })?;
                if raw_val.len() > MAX_HEADER_VALUE_LEN {
                    return Err(SandboxError::HttpDenied(
                        "HTTP header value exceeds length limit".to_owned(),
                    ));
                }
                substitute_secret_placeholders(&raw_val, secrets, true)?
            }
            Value::UserData(ud) if ud.is::<SecretHandle>() => {
                let handle = ud
                    .borrow::<SecretHandle>()
                    .map_err(|_| SandboxError::Runtime("invalid SecretRef handle".to_owned()))?;
                let secret_bytes = secrets.get_by_handle(&handle)?;
                let text = std::str::from_utf8(secret_bytes).map_err(|_| {
                    SandboxError::HttpDenied("HTTP header secret value is not UTF-8".to_owned())
                })?;
                reject_header_control_chars(text)?;
                Zeroizing::new(text.to_owned())
            }
            _ => {
                return Err(SandboxError::HttpDenied(
                    "HTTP header values must be strings or SecretRef".to_owned(),
                ));
            }
        };

        if val_rendered.len() > MAX_HEADER_VALUE_LEN {
            return Err(SandboxError::HttpDenied(
                "HTTP header value exceeds length limit".to_owned(),
            ));
        }
        out.insert(normalized_name, val_rendered);
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<String, SandboxError> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_LEN || !name.bytes().all(is_http_token_byte)
    {
        return Err(SandboxError::HttpDenied(
            "invalid HTTP header name".to_owned(),
        ));
    }
    let lower = name.to_ascii_lowercase();
    if FORBIDDEN_HEADERS.contains(&lower.as_str()) {
        return Err(SandboxError::HttpDenied(format!(
            "header `{lower}` is controlled by the host"
        )));
    }
    Ok(lower)
}

const fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn reject_header_control_chars(val: &str) -> Result<(), SandboxError> {
    if val
        .bytes()
        .any(|b| !b.is_ascii() || (b.is_ascii_control() && b != b'\t'))
    {
        return Err(SandboxError::HttpDenied(
            "HTTP header value contains forbidden control or non-ASCII bytes".to_owned(),
        ));
    }
    Ok(())
}

fn substitute_secret_placeholders(
    input: &str,
    secrets: &SecretStore,
    header_mode: bool,
) -> Result<Zeroizing<String>, SandboxError> {
    if header_mode {
        reject_header_control_chars(input)?;
    }

    let mut total_len = 0usize;
    visit_secret_segments(input, secrets, header_mode, |seg| {
        total_len = total_len
            .checked_add(seg.len())
            .ok_or_else(|| SandboxError::HttpDenied("HTTP payload length overflow".to_owned()))?;
        Ok(())
    })?;

    let mut out = Zeroizing::new(String::with_capacity(total_len));
    visit_secret_segments(input, secrets, header_mode, |seg| {
        out.push_str(seg);
        Ok(())
    })?;
    Ok(out)
}

fn visit_secret_segments<F>(
    input: &str,
    secrets: &SecretStore,
    header_mode: bool,
    mut sink: F,
) -> Result<(), SandboxError>
where
    F: FnMut(&str) -> Result<(), SandboxError>,
{
    const PREFIX: &str = "{secret:";
    let mut rest = input;
    while let Some(start) = rest.find(PREFIX) {
        if start > 0 {
            sink(&rest[..start])?;
        }
        let after_prefix = &rest[start + PREFIX.len()..];
        let Some(end) = after_prefix.find('}') else {
            return Err(SandboxError::HttpDenied(
                "unclosed `{secret:...}` placeholder".to_owned(),
            ));
        };
        let key = &after_prefix[..end];
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
        {
            return Err(SandboxError::HttpDenied(
                "invalid secret name in placeholder".to_owned(),
            ));
        }
        let secret_bytes = secrets.get_by_name(key)?;
        let secret_text = std::str::from_utf8(secret_bytes)
            .map_err(|_| SandboxError::HttpDenied(format!("secret `{key}` is not valid UTF-8")))?;
        if header_mode {
            reject_header_control_chars(secret_text)?;
        }
        sink(secret_text)?;
        rest = &after_prefix[end + 1..];
    }
    if !rest.is_empty() {
        sink(rest)?;
    }
    Ok(())
}

struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum JsonSink<'a> {
    Measure(&'a mut ByteCounter, usize),
    Write(&'a mut Zeroizing<Vec<u8>>, usize),
}

impl JsonSink<'_> {
    fn push_raw(&mut self, bytes: &[u8]) -> Result<(), SandboxError> {
        match self {
            Self::Measure(counter, max_bytes) => {
                if counter.0.saturating_add(bytes.len()) > *max_bytes {
                    return Err(SandboxError::HttpDenied(format!(
                        "request JSON body exceeds {max_bytes} byte limit"
                    )));
                }
                counter.0 += bytes.len();
                Ok(())
            }
            Self::Write(buf, max_bytes) => {
                if buf.len().saturating_add(bytes.len()) > *max_bytes {
                    return Err(SandboxError::HttpDenied(format!(
                        "request JSON body exceeds {max_bytes} byte limit"
                    )));
                }
                buf.extend_from_slice(bytes);
                Ok(())
            }
        }
    }

    fn push_escaped_str(&mut self, text: &str) -> Result<(), SandboxError> {
        match self {
            Self::Measure(counter, max_bytes) => {
                let before = counter.0;
                serde_json::to_writer(&mut **counter, text).map_err(|_| {
                    SandboxError::HttpDenied("failed to measure JSON string".to_owned())
                })?;
                if counter.0 < before || counter.0 > *max_bytes {
                    return Err(SandboxError::HttpDenied(format!(
                        "request JSON body exceeds {max_bytes} byte limit"
                    )));
                }
                Ok(())
            }
            Self::Write(buf, max_bytes) => {
                let before = buf.len();
                let mut measure = ByteCounter(before);
                serde_json::to_writer(&mut measure, text).map_err(|_| {
                    SandboxError::HttpDenied("failed to measure JSON string".to_owned())
                })?;
                if measure.0 > *max_bytes {
                    return Err(SandboxError::HttpDenied(format!(
                        "request JSON body exceeds {max_bytes} byte limit"
                    )));
                }
                let raw_vec: &mut Vec<u8> = buf;
                serde_json::to_writer(raw_vec, text).map_err(|_| {
                    SandboxError::HttpDenied("failed to encode JSON string".to_owned())
                })
            }
        }
    }
}

fn encode_lua_json(
    value: &Value,
    secrets: &SecretStore,
    max_depth: usize,
    max_nodes: usize,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, SandboxError> {
    let mut counter = ByteCounter(0);
    let mut measure_nodes = 0usize;
    emit_json_value(
        value,
        secrets,
        0,
        max_depth,
        max_nodes,
        &mut measure_nodes,
        &mut JsonSink::Measure(&mut counter, max_bytes),
    )?;

    let mut buf = Zeroizing::new(Vec::with_capacity(counter.0));
    let mut write_nodes = 0usize;
    emit_json_value(
        value,
        secrets,
        0,
        max_depth,
        max_nodes,
        &mut write_nodes,
        &mut JsonSink::Write(&mut buf, max_bytes),
    )?;
    Ok(buf)
}

fn emit_json_value(
    value: &Value,
    secrets: &SecretStore,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
    nodes: &mut usize,
    sink: &mut JsonSink<'_>,
) -> Result<(), SandboxError> {
    if depth > max_depth {
        return Err(SandboxError::OutputDepthExceeded { limit: max_depth });
    }
    *nodes += 1;
    if *nodes > max_nodes {
        return Err(SandboxError::OutputSizeExceeded { limit: max_nodes });
    }

    match value {
        Value::Nil => sink.push_raw(b"null"),
        Value::Boolean(b) => sink.push_raw(if *b { b"true" } else { b"false" }),
        Value::Integer(i) => sink.push_raw(i.to_string().as_bytes()),
        Value::Number(n) => {
            if !n.is_finite() {
                return Err(SandboxError::HttpDenied(
                    "non-finite number cannot be serialized to JSON".to_owned(),
                ));
            }
            sink.push_raw(n.to_string().as_bytes())
        }
        Value::String(s) => {
            let text = s
                .to_str()
                .map_err(|_| SandboxError::HttpDenied("JSON string must be UTF-8".to_owned()))?;
            if text.contains("{secret:") {
                let rendered = substitute_secret_placeholders(&text, secrets, false)?;
                sink.push_escaped_str(&rendered)
            } else {
                sink.push_escaped_str(&text)
            }
        }
        Value::UserData(ud) => {
            if !ud.is::<SecretHandle>() {
                return Err(SandboxError::HttpDenied(
                    "unsupported userdata inside JSON body".to_owned(),
                ));
            }
            let handle = ud
                .borrow::<SecretHandle>()
                .map_err(|_| SandboxError::Runtime("invalid SecretRef handle".to_owned()))?;
            let secret_bytes = secrets.get_by_handle(&handle)?;
            let text = std::str::from_utf8(secret_bytes).map_err(|_| {
                SandboxError::HttpDenied("secret value is not valid UTF-8 for JSON".to_owned())
            })?;
            sink.push_escaped_str(text)
        }
        Value::Table(tbl) => {
            emit_json_table(tbl, secrets, depth, max_depth, max_nodes, nodes, sink)
        }
        other => Err(SandboxError::HttpDenied(format!(
            "unsupported type in JSON body: {}",
            other.type_name()
        ))),
    }
}

fn emit_json_table(
    table: &Table,
    secrets: &SecretStore,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
    nodes: &mut usize,
    sink: &mut JsonSink<'_>,
) -> Result<(), SandboxError> {
    let mut entries = Vec::new();
    let mut all_positive_ints = true;
    for pair in table.pairs::<Value, Value>() {
        if nodes.saturating_add(entries.len()).saturating_add(1) > max_nodes {
            return Err(SandboxError::OutputSizeExceeded { limit: max_nodes });
        }
        let (k, v) = pair.map_err(|e| SandboxError::HttpDenied(e.to_string()))?;
        match &k {
            Value::Integer(i) if *i >= 1 => {}
            _ => all_positive_ints = false,
        }
        entries.push((k, v));
    }

    if entries.is_empty() {
        return sink.push_raw(b"{}");
    }

    let next_depth = depth + 1;
    if next_depth > max_depth {
        return Err(SandboxError::OutputDepthExceeded { limit: max_depth });
    }

    if all_positive_ints {
        let expected_len = i64::try_from(entries.len()).unwrap_or(i64::MAX);
        let mut sequential = vec![None; entries.len()];
        let mut is_dense = true;
        for (k, v) in &entries {
            if let Value::Integer(i) = k
                && *i >= 1
                && *i <= expected_len
                && let Ok(slot) = usize::try_from(*i - 1)
                && sequential[slot].is_none()
            {
                sequential[slot] = Some(v);
                continue;
            }
            is_dense = false;
            break;
        }
        if is_dense {
            sink.push_raw(b"[")?;
            for (idx, item) in sequential.into_iter().flatten().enumerate() {
                if idx > 0 {
                    sink.push_raw(b",")?;
                }
                emit_json_value(item, secrets, next_depth, max_depth, max_nodes, nodes, sink)?;
            }
            return sink.push_raw(b"]");
        }
    }

    let mut keyed: BTreeMap<String, Value> = BTreeMap::new();
    for (k, v) in entries {
        let key = match k {
            Value::String(s) => s
                .to_str()
                .map_err(|_| SandboxError::HttpDenied("JSON object key must be UTF-8".to_owned()))?
                .to_owned(),
            Value::Integer(i) => i.to_string(),
            other => {
                return Err(SandboxError::HttpDenied(format!(
                    "unsupported JSON key type: {}",
                    other.type_name()
                )));
            }
        };
        if keyed.contains_key(&key) {
            return Err(SandboxError::HttpDenied(format!(
                "duplicate stringified JSON key: {key}"
            )));
        }
        keyed.insert(key, v);
    }

    sink.push_raw(b"{")?;
    for (idx, (k, v)) in keyed.iter().enumerate() {
        if idx > 0 {
            sink.push_raw(b",")?;
        }
        sink.push_escaped_str(k)?;
        sink.push_raw(b":")?;
        emit_json_value(v, secrets, next_depth, max_depth, max_nodes, nodes, sink)?;
    }
    sink.push_raw(b"}")
}
