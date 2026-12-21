//! Hub v2 HTTP/1.1 + TLS client, canonical request signer, and receipt continuity verifier.

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use serde_json::Value;
use url::{Host, Url};
use zeroize::Zeroize;

use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::random;
use envs_server::SignedReceipt;
use envs_server::error::{format_utc_rfc3339_ms, now_utc_ms};
use envs_server::protocol::{
    LastSeenReceipt, ProtocolError, ReceiptData, ReceiptExpectation, RequestSignParams,
    decode_lower_hex_fixed, normalize_authority, parse_timestamp_rfc3339_ms, receipt_signing_input,
    request_signing_input, verify_receipt_continuity, verify_receipt_signature,
};
use envs_store::hub_trust::{HubPinRecord, HubReceiptState};
use envs_store::{CatalogState, TrustStore};

const DEFAULT_HUB_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_HEAD_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_RECEIPT_AGE_MS: i64 = 300_000;

/// Validated Hub v2 base origin and normalized HTTP authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHubOrigin {
    pub canonical_origin: String,
    pub authority: String,
    pub connect_host: String,
    pub sni_host: String,
    pub port: u16,
    pub is_tls: bool,
}

/// Raw HTTP response returned by [`HubClient`].
#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpReply {
    /// Parses standard Hub v2 error JSON fields `(code, message, optional conflict receipt)`.
    #[must_use]
    pub fn parse_error(&self) -> (String, String, Option<SignedReceipt>) {
        let Ok(val) = serde_json::from_slice::<Value>(&self.body) else {
            return (
                "http_error".into(),
                format!("HTTP {} with non-JSON response", self.status),
                None,
            );
        };
        let code = val
            .get("error")
            .and_then(|e| e.get("code").or(Some(e)))
            .and_then(Value::as_str)
            .unwrap_or("http_error")
            .to_owned();
        let message = val
            .get("error")
            .and_then(|e| e.get("message"))
            .or_else(|| val.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("request failed")
            .to_owned();
        let receipt = val
            .get("receipt")
            .cloned()
            .and_then(|r| serde_json::from_value::<SignedReceipt>(r).ok());
        (code, message, receipt)
    }
}

/// Parses a Hub v2 origin (`https://` required except `127.0.0.1` / `localhost` / `[::1]`).
///
/// # Errors
/// Returns an explicit security error string on plaintext non-loopback HTTP, userinfo, paths, or
/// query/fragment syntax.
pub fn parse_hub_origin(raw: &str) -> Result<ParsedHubOrigin, String> {
    if raw.is_empty()
        || raw.chars().any(|c| c <= '\x20' || c == '\x7f')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err("hub origin must be a clean base URL without query or fragment".into());
    }
    let parsed = Url::parse(raw).map_err(|_| "malformed hub origin URL".to_owned())?;
    let is_tls = match parsed.scheme() {
        "https" => true,
        "http" => {
            if !is_loopback_host(parsed.host().as_ref()) {
                return Err(
                    "plaintext http:// hub origin is allowed only for loopback hosts".into(),
                );
            }
            false
        }
        other => return Err(format!("unsupported hub URL scheme {other}")),
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || raw
            .split_once("://")
            .and_then(|(_, rest)| rest.split('/').next())
            .is_some_and(|auth| auth.contains('@'))
    {
        return Err("hub origin must not contain userinfo".into());
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err("hub origin must not include a base path".into());
    }
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or("hub origin has invalid port")?;
    if !is_tls && port == 443 {
        return Err("plaintext http:// hub origin cannot use port 443".into());
    }
    let (connect_host, sni_host, host_authority) = extract_origin_host(&parsed, is_tls, port)?;
    let authority = normalize_authority(&host_authority).map_err(|e| e.to_string())?;
    Ok(ParsedHubOrigin {
        canonical_origin: format!("{}://{authority}", parsed.scheme()),
        authority,
        connect_host,
        sni_host,
        port,
        is_tls,
    })
}

/// Validated endpoint URL guaranteed to share exact scheme/host/port origin with an issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    pub origin: ParsedHubOrigin,
    pub path: String,
    pub query: String,
}

/// Returns true if `raw` contains whitespace, ASCII/C1 control characters, Unicode bidirectional
/// formatting characters, or backslashes that could smuggle host/path semantics.
#[must_use]
pub(crate) fn has_unsafe_url_chars(raw: &str) -> bool {
    raw.chars().any(|c| {
        c <= '\x20'
            || ('\u{007f}'..='\u{009f}').contains(&c)
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            || c == '\\'
    })
}

/// Parses a full endpoint URL (`origin` + `path` + optional `query`) and verifies its canonical
/// origin exactly matches `expected_origin`.
///
/// # Errors
/// Returns an explicit security error on malformed URLs, fragments, userinfo, control characters,
/// or cross-origin / scheme mismatch.
pub fn parse_endpoint_for_origin(
    raw_url: &str,
    expected_origin: &ParsedHubOrigin,
) -> Result<ValidatedEndpoint, String> {
    if raw_url.is_empty() || has_unsafe_url_chars(raw_url) || raw_url.contains('#') {
        return Err(
            "endpoint URL must be a clean URL without whitespace, control chars, or fragment"
                .into(),
        );
    }
    let parsed = Url::parse(raw_url).map_err(|_| "malformed endpoint URL".to_owned())?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || raw_url
            .split_once("://")
            .and_then(|(_, rest)| rest.split(['/', '?']).next())
            .is_some_and(|auth| auth.contains('@'))
    {
        return Err("endpoint URL must not contain userinfo".into());
    }
    if !parsed.scheme().eq_ignore_ascii_case("https") && parsed.port() == Some(443) {
        return Err("plaintext http:// on port 443 is refused".into());
    }
    let host_str = parsed
        .host_str()
        .ok_or("endpoint URL requires a hostname")?;
    let port_suffix = match parsed.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    let origin_base = format!("{}://{host_str}{port_suffix}", parsed.scheme());
    let origin = parse_hub_origin(&origin_base)?;
    if origin.canonical_origin != expected_origin.canonical_origin {
        return Err(format!(
            "endpoint origin {} does not match expected issuer origin {}",
            origin.canonical_origin, expected_origin.canonical_origin
        ));
    }
    let path = if parsed.path().is_empty() {
        "/".to_owned()
    } else {
        parsed.path().to_owned()
    };
    let query = parsed.query().unwrap_or("").to_owned();
    Ok(ValidatedEndpoint {
        origin,
        path,
        query,
    })
}

pub(crate) fn is_loopback_host(host: Option<&Host<&str>>) -> bool {
    match host {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => v6.is_loopback(),
        None => false,
    }
}

fn extract_origin_host(
    parsed: &Url,
    is_tls: bool,
    port: u16,
) -> Result<(String, String, String), String> {
    let default_port = if is_tls { 443 } else { 80 };
    let host = parsed.host().ok_or("hub origin requires a hostname")?;
    let (connect_host, sni_host, bracketed) = match host {
        Host::Domain(d) => {
            let trimmed = d.trim_end_matches('.');
            if trimmed.is_empty() {
                return Err("hub origin hostname cannot be empty".into());
            }
            (trimmed.to_owned(), trimmed.to_owned(), trimmed.to_owned())
        }
        Host::Ipv4(v4) => {
            let s = v4.to_string();
            (s.clone(), s.clone(), s)
        }
        Host::Ipv6(v6) => {
            let s = v6.to_string();
            (s.clone(), s.clone(), format!("[{s}]"))
        }
    };
    let auth = if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    };
    Ok((connect_host, sni_host, auth))
}

/// Blocking HTTP/1.1 + `rustls` client bound to one pinned Hub origin.
#[derive(Clone)]
pub struct HubClient {
    origin: ParsedHubOrigin,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl std::fmt::Debug for HubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubClient")
            .field("origin", &self.origin.canonical_origin)
            .finish_non_exhaustive()
    }
}

impl HubClient {
    /// Initializes a client for `raw_origin`, loading native OS trust roots if `https://`.
    ///
    /// # Errors
    /// Returns a human-readable error if `raw_origin` fails security checks or TLS setup fails.
    pub fn new(raw_origin: &str) -> Result<Self, String> {
        let origin = parse_hub_origin(raw_origin)?;
        let mut root_store = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Self {
            origin,
            tls_config: Arc::new(tls_config),
            timeout: DEFAULT_HUB_TIMEOUT,
        })
    }

    /// Sends an unauthenticated HTTP request (`GET /v2/health`).
    ///
    /// # Errors
    /// Returns an explicit error string on transport, timeout, redirect, or framing failure.
    pub fn request_public(&self, method: &str, path: &str) -> Result<HttpReply, String> {
        let headers = vec![("Host".into(), self.origin.authority.clone())];
        self.execute(method, path, "", &headers, &[])
    }

    /// Sends an HTTP request with custom headers and body without `hub-v2-req` signature headers.
    ///
    /// # Errors
    /// Returns an explicit error string on transport, timeout, redirect, or framing failure.
    pub fn request_raw(
        &self,
        method: &str,
        path: &str,
        query: &str,
        extra_headers: &[(String, String)],
        body: &[u8],
    ) -> Result<HttpReply, String> {
        let mut headers = vec![("Host".into(), self.origin.authority.clone())];
        headers.extend(extra_headers.iter().cloned());
        let res = self.execute(method, path, query, &headers, body);
        for (_, v) in &mut headers {
            v.zeroize();
        }
        res
    }

    /// Sends a canonically signed `hub-v2-req` request using `identity`.
    ///
    /// # Errors
    /// Returns an explicit error on signing, transport, redirect, or framing failure.
    #[allow(clippy::too_many_arguments)]
    pub fn request_signed(
        &self,
        identity: &Identity,
        method: &str,
        path: &str,
        query: &str,
        catalog_id: Option<&str>,
        body: &[u8],
        extra_headers: &[(String, String)],
    ) -> Result<HttpReply, String> {
        let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
        let ts = format_utc_rfc3339_ms(now_ms).map_err(|e| e.to_string())?;
        let nonce_raw: [u8; 16] = random::bytes().map_err(|e| format!("nonce rng: {e}"))?;
        let nonce = hex_lower(&nonce_raw);
        let bsha = sha256(body);
        let sign_in = request_signing_input(&RequestSignParams {
            host_authority: &self.origin.authority,
            method,
            path,
            query,
            body_sha256: &bsha,
            timestamp: &ts,
            nonce: &nonce,
            catalog_id,
        })
        .map_err(|e| format!("canonical request signing error: {e}"))?;
        let sig = hex_lower(&identity.sign(&sign_in));

        let mut headers = vec![
            ("Host".into(), self.origin.authority.clone()),
            ("X-Envs-Signer".into(), identity.fingerprint()),
            ("X-Envs-Timestamp".into(), ts),
            ("X-Envs-Nonce".into(), nonce),
            ("X-Envs-Signature".into(), sig),
            ("Content-Type".into(), "application/json".into()),
        ];
        headers.extend(extra_headers.iter().cloned());
        let res = self.execute(method, path, query, &headers, body);
        for (_, v) in &mut headers {
            v.zeroize();
        }
        res
    }

    fn execute(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<HttpReply, String> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or("hub request timeout overflow")?;
        let addrs: Vec<_> = (self.origin.connect_host.as_str(), self.origin.port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve {}: {e}", self.origin.connect_host))?
            .collect();
        let addr = *addrs
            .first()
            .ok_or_else(|| format!("no IP resolved for {}", self.origin.connect_host))?;
        let tcp = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| format!("connect {}: {e}", self.origin.canonical_origin))?;
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or("hub request timed out during connect")?;
        tcp.set_read_timeout(Some(rem))
            .map_err(|e| format!("set_read_timeout: {e}"))?;
        tcp.set_write_timeout(Some(rem))
            .map_err(|e| format!("set_write_timeout: {e}"))?;

        let dtcp = DeadlineTcp {
            inner: tcp,
            deadline,
        };
        let mut stream = if self.origin.is_tls {
            let sni = ServerName::try_from(self.origin.sni_host.clone())
                .map_err(|_| "invalid hub TLS hostname".to_owned())?;
            let conn = rustls::ClientConnection::new(Arc::clone(&self.tls_config), sni)
                .map_err(|e| format!("TLS init error: {e}"))?;
            ClientStream::Tls(Box::new(rustls::StreamOwned::new(conn, dtcp)))
        } else {
            ClientStream::Plain(dtcp)
        };

        write_request(&mut stream, method, path, query, headers, body)?;
        read_response(&mut stream)
    }
}

struct DeadlineTcp {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineTcp {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "hub request deadline exceeded"))
    }
}

impl Read for DeadlineTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        self.inner.set_read_timeout(Some(rem))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self.remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.flush()
    }
}

enum ClientStream {
    Plain(DeadlineTcp),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, DeadlineTcp>>),
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn write_request(
    stream: &mut ClientStream,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), String> {
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut head =
        format!("{method} {target} HTTP/1.1\r\nConnection: close\r\nAccept: application/json\r\n");
    if !body.is_empty() || matches!(method, "POST" | "PUT") {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    for (k, v) in headers {
        if k.bytes().any(|b| matches!(b, b'\r' | b'\n' | b':'))
            || v.bytes().any(|b| matches!(b, b'\r' | b'\n'))
        {
            head.zeroize();
            return Err("invalid HTTP header characters".into());
        }
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    let send_res = stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to send hub request: {e}"));
    head.zeroize();
    send_res
}

fn read_response(stream: &mut ClientStream) -> Result<HttpReply, String> {
    let (head_buf, tail) = read_head(stream)?;
    let mut slots = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut slots);
    let Ok(httparse::Status::Complete(_)) = parsed.parse(&head_buf) else {
        return Err("malformed HTTP response from hub".into());
    };
    let status = parsed.code.unwrap_or(500);
    if (300..=399).contains(&status) {
        return Err(format!("hub HTTP redirect ({status}) refused"));
    }
    let mut hdrs = BTreeMap::new();
    for h in parsed.headers.iter() {
        let name = h.name.to_ascii_lowercase();
        let val = std::str::from_utf8(h.value)
            .map_err(|_| "non-UTF-8 HTTP header value from hub")?
            .trim()
            .to_owned();
        if matches!(name.as_str(), "content-length" | "transfer-encoding")
            && hdrs.contains_key(&name)
        {
            return Err(format!("duplicate {name} header from hub"));
        }
        hdrs.insert(name, val);
    }
    let body = read_body(stream, &hdrs, tail)?;
    Ok(HttpReply { status, body })
}

fn read_head(stream: &mut ClientStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let cap = MAX_RESPONSE_HEAD_BYTES + 4;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let tail = buf.split_off(pos + 4);
            return Ok((buf, tail));
        }
        if buf.len() >= cap {
            return Err("hub response headers exceed 32 KiB limit".into());
        }
        let max_read = cap.saturating_sub(buf.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..max_read])
            .map_err(|e| format!("failed reading hub headers: {e}"))?;
        if n == 0 {
            return Err("hub closed connection before response headers completed".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn read_body(
    stream: &mut ClientStream,
    hdrs: &BTreeMap<String, String>,
    mut out: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if hdrs.contains_key("content-length") && hdrs.contains_key("transfer-encoding") {
        return Err("hub response contains both Content-Length and Transfer-Encoding".into());
    }
    let is_chunked = match hdrs.get("transfer-encoding") {
        Some(te) if te.eq_ignore_ascii_case("chunked") => true,
        Some(_) => return Err("unsupported Transfer-Encoding header from hub".into()),
        None => false,
    };
    let expect = hdrs
        .get("content-length")
        .map(|raw| {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length");
            }
            raw.parse::<usize>().map_err(|_| "invalid Content-Length")
        })
        .transpose()?;
    if expect.is_some_and(|len| len > MAX_RESPONSE_BODY_BYTES)
        || out.len() > MAX_RESPONSE_BODY_BYTES
    {
        return Err("hub response exceeds 64 MiB limit".into());
    }
    let mut chunk = [0u8; 8192];
    while expect.is_none_or(|len| out.len() < len) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_RESPONSE_BODY_BYTES {
                    return Err("hub response exceeds 64 MiB limit".into());
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) => return Err(format!("failed reading hub body: {e}")),
        }
    }
    if let Some(len) = expect {
        if out.len() < len {
            return Err("truncated HTTP response body from hub".into());
        }
        out.truncate(len);
    }
    if is_chunked {
        return decode_chunked(&out);
    }
    Ok(out)
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked response from hub".into());
        };
        let line = std::str::from_utf8(&raw[pos..pos + end]).unwrap_or("");
        let hex_len = line.split(';').next().unwrap_or("").trim();
        if hex_len.is_empty() || !hex_len.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid chunked response length".into());
        }
        let size = usize::from_str_radix(hex_len, 16).map_err(|_| "chunk size overflow")?;
        pos += end + 2;
        if size == 0 {
            if &raw[pos..] != b"\r\n" {
                return Err("trailing or missing terminating CRLF in chunked response".into());
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BODY_BYTES {
            return Err("hub chunked response exceeds 64 MiB limit".into());
        }
        if pos.saturating_add(size).saturating_add(2) > raw.len()
            || &raw[pos + size..pos + size + 2] != b"\r\n"
        {
            return Err("truncated or malformed chunk data from hub".into());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
    Err("missing final zero chunk from hub".into())
}

/// Verifies `receipt` signature, key pin, catalog match, freshness, rollback, and equivocation
/// in memory without persisting to `TrustStore`.
///
/// # Errors
/// Returns an explicit security error string on any pin mismatch, bad signature, rollback, or
/// equivocation.
pub fn verify_receipt_in_memory(
    pin: &HubPinRecord,
    receipt: &SignedReceipt,
    local_state: &CatalogState,
    now_ms: i64,
) -> Result<HubReceiptState, String> {
    if receipt.hub_id != pin.hub_id {
        return Err(format!(
            "hub security error: hub_id {} does not match pinned {}",
            receipt.hub_id, pin.hub_id
        ));
    }
    let key = resolve_pinned_key(pin, &receipt.hub_key_id, now_ms)?;
    let gen_hash: [u8; 32] = decode_lower_hex_fixed(&receipt.genesis_hash)
        .map_err(|e| format!("receipt genesis_hash: {e}"))?;
    let head_hash: [u8; 32] = decode_lower_hex_fixed(&receipt.head_hash)
        .map_err(|e| format!("receipt head_hash: {e}"))?;
    let rdata = ReceiptData {
        hub_id: &receipt.hub_id,
        hub_origin: &receipt.hub_origin,
        hub_key_id: &receipt.hub_key_id,
        catalog_id: &receipt.catalog_id,
        genesis_hash: &gen_hash,
        head_seq: receipt.head_seq,
        head_hash: &head_hash,
        issued_at: &receipt.issued_at,
    };
    let _ = receipt_signing_input(&rdata).map_err(|e| format!("malformed receipt: {e}"))?;
    verify_receipt_signature(&key.ed25519_pubkey, &rdata, &receipt.signature)
        .map_err(|e| format!("hub receipt signature verification failed: {e}"))?;

    let expected_cat_id = format_uuid(&pin.catalog_id);
    let last_seen = pin.last_receipt.map(|r| LastSeenReceipt {
        head_seq: r.head_seq,
        head_hash: r.head_hash,
        issued_at_ms: r.issued_at_ms,
    });
    let next_seen = verify_receipt_continuity(
        &rdata,
        &ReceiptExpectation {
            origin: &pin.hub_origin,
            key_id: &key.key_id,
            catalog_id: &expected_cat_id,
            genesis_hash: &pin.genesis_hash,
            now_ms,
            max_age_ms: MAX_RECEIPT_AGE_MS,
        },
        last_seen.as_ref(),
        local_state.hash_at(receipt.head_seq).as_ref(),
    )
    .map_err(format_continuity_error)?;
    Ok(HubReceiptState {
        head_seq: next_seen.head_seq,
        head_hash: next_seen.head_hash,
        issued_at_ms: next_seen.issued_at_ms,
    })
}

/// Verifies `receipt` signature, key pin, catalog match, freshness, rollback, and equivocation,
/// then advances `TrustStore`'s monotonic companion record.
///
/// # Errors
/// Returns an explicit security error string on any pin mismatch, bad signature, rollback, or
/// equivocation.
pub fn verify_and_record_receipt(
    trust: &TrustStore,
    pin: &HubPinRecord,
    receipt: &SignedReceipt,
    local_state: &CatalogState,
    now_ms: i64,
) -> Result<(), String> {
    let next = verify_receipt_in_memory(pin, receipt, local_state, now_ms)?;
    trust
        .advance_hub_receipt(
            &pin.genesis_hash,
            next,
            local_state.hash_at(receipt.head_seq),
        )
        .map_err(|e| format!("hub trust continuity update refused: {e}"))
}

fn check_key_expiry(key: &envs_store::PinnedHubKey, now_ms: i64) -> Result<(), String> {
    if let Some(na) = &key.not_after {
        let exp_ms = parse_timestamp_rfc3339_ms(na)
            .map_err(|e| format!("invalid pinned hub key expiry: {e}"))?;
        if now_ms > exp_ms {
            return Err(format!(
                "hub security error: key_id {} expired at {na}",
                key.key_id
            ));
        }
    }
    Ok(())
}

fn resolve_pinned_key<'a>(
    pin: &'a HubPinRecord,
    key_id: &str,
    now_ms: i64,
) -> Result<&'a envs_store::PinnedHubKey, String> {
    if pin.active_key.key_id == key_id {
        check_key_expiry(&pin.active_key, now_ms)?;
        return Ok(&pin.active_key);
    }
    if let Some(ovl) = &pin.overlap_key
        && ovl.key_id == key_id
    {
        check_key_expiry(ovl, now_ms)?;
        return Ok(ovl);
    }
    Err(format!(
        "hub security error: unpinned hub_key_id {key_id} (expected {})",
        pin.active_key.key_id
    ))
}

fn format_continuity_error(err: ProtocolError) -> String {
    match err {
        ProtocolError::RollbackDetected => {
            "hub security error: server receipt rolled back catalog head sequence".into()
        }
        ProtocolError::EquivocationDetected => {
            "hub security error: server equivocation detected (conflicting head_hash for sequence)"
                .into()
        }
        ProtocolError::StaleReceipt => {
            "hub security error: receipt is stale or regressed in timestamp".into()
        }
        other => format!("hub security error: {other}"),
    }
}

/// Formats a raw 16-byte `UUIDv7` as canonical lowercase dashed hex.
#[must_use]
pub fn format_uuid(id: &[u8; 16]) -> String {
    let h = hex_lower(id);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::{parse_endpoint_for_origin, parse_hub_origin};

    #[test]
    fn endpoint_parser_enforces_exact_origin_and_allows_path_query() {
        let issuer = parse_hub_origin("https://auth.example.com").unwrap();
        let ep = parse_endpoint_for_origin(
            "https://AUTH.example.com:443/oauth/token?tenant=t1",
            &issuer,
        )
        .unwrap();
        assert_eq!(ep.origin.canonical_origin, "https://auth.example.com");
        assert_eq!(ep.path, "/oauth/token");
        assert_eq!(ep.query, "tenant=t1");

        assert!(
            parse_endpoint_for_origin("https://evil.example.com/oauth/token", &issuer).is_err()
        );
        assert!(parse_endpoint_for_origin("http://auth.example.com/oauth/token", &issuer).is_err());
        assert!(
            parse_endpoint_for_origin("https://auth.example.com:8443/oauth/token", &issuer)
                .is_err()
        );
        assert!(
            parse_endpoint_for_origin("https://user@auth.example.com/oauth/token", &issuer)
                .is_err()
        );
        assert!(
            parse_endpoint_for_origin("https://auth.example.com/oauth/token#frag", &issuer)
                .is_err()
        );
    }
}
