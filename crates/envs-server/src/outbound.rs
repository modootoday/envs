//! SSRF-hardened DNS-pinned outbound HTTPS client (`docs/protocol/hub-v2.md` section 8).

use std::collections::BTreeMap;
use std::fmt::{self, Write as FmtWrite};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use url::{Host, Url};

use crate::error::ServerError;
use crate::protocol::is_forbidden_ssrf_ip;

const MAX_RESPONSE_HEAD_BYTES: usize = 32 * 1024;
const MAX_REDIRECT_START: u16 = 300;
const MAX_REDIRECT_END: u16 = 399;

/// Parsed, canonicalized HTTPS URL guaranteed not to target forbidden literal IPs or userinfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHttpsUrl {
    pub canonical: String,
    pub sni_host: String,
    pub host_header: String,
    pub port: u16,
    pub request_target: String,
}

/// Bounded HTTP response returned by [`OutboundHttp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Outbound HTTP abstraction enabling SSRF-pinned production TLS and deterministic test mocks.
pub trait OutboundHttp: Send + Sync + fmt::Debug {
    /// Validates a user-supplied URL before persistence (e.g. webhook registration or OIDC issuer).
    ///
    /// # Errors
    /// Returns `ServerError::SsrfBlocked` if the URL violates section 8 SSRF constraints.
    fn validate_registration_url(&self, raw: &str) -> Result<String, ServerError>;

    /// Executes an HTTPS `GET` with strict timeout, no redirects, and bounded response bytes.
    ///
    /// # Errors
    /// Returns `ServerError` on SSRF denial, redirect, timeout, or transport failure.
    fn get(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<OutboundResponse, ServerError>;

    /// Executes an HTTPS `POST` with JSON payload, custom headers, no redirects, and size cap.
    ///
    /// # Errors
    /// Returns `ServerError` on SSRF denial, redirect, timeout, or transport failure.
    fn post_json(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<OutboundResponse, ServerError>;
}

/// Parses and enforces section 8 URL constraints (`https://` only, no userinfo/fragment/forbidden IP).
///
/// # Errors
/// Returns `ServerError::SsrfBlocked` on any disallowed URL syntax, scheme, or IP literal.
pub fn validate_https_url(raw: &str) -> Result<ValidatedHttpsUrl, ServerError> {
    if raw.is_empty() || raw.chars().any(|c| c <= '\x20' || c == '\x7f') || raw.contains('#') {
        return Err(ServerError::SsrfBlocked(
            "outbound URL contains disallowed whitespace, control characters, or fragment".into(),
        ));
    }
    let parsed =
        Url::parse(raw).map_err(|_| ServerError::SsrfBlocked("malformed outbound URL".into()))?;
    if parsed.scheme() != "https" {
        return Err(ServerError::SsrfBlocked(
            "outbound URL scheme must be https".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ServerError::SsrfBlocked(
            "outbound URL must not contain userinfo".into(),
        ));
    }
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or_else(|| ServerError::SsrfBlocked("outbound URL port is invalid".into()))?;

    let (sni_host, host_for_header) = extract_safe_host(&parsed)?;
    let host_header = if port == 443 {
        host_for_header
    } else {
        format!("{host_for_header}:{port}")
    };
    let request_target = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_owned(),
    };
    Ok(ValidatedHttpsUrl {
        canonical: parsed.as_str().to_owned(),
        sni_host,
        host_header,
        port,
        request_target,
    })
}

fn extract_safe_host(parsed: &Url) -> Result<(String, String), ServerError> {
    let host = parsed
        .host()
        .ok_or_else(|| ServerError::SsrfBlocked("outbound URL host is required".into()))?;
    match host {
        Host::Domain(dom) => {
            let trimmed = dom.trim_end_matches('.');
            if trimmed.is_empty() {
                return Err(ServerError::SsrfBlocked(
                    "outbound URL host cannot be empty".into(),
                ));
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>()
                && is_forbidden_ssrf_ip(ip)
            {
                return Err(ServerError::SsrfBlocked(
                    "outbound IP address falls in a forbidden range".into(),
                ));
            }
            Ok((trimmed.to_owned(), trimmed.to_owned()))
        }
        Host::Ipv4(v4) => {
            if is_forbidden_ssrf_ip(IpAddr::V4(v4)) {
                return Err(ServerError::SsrfBlocked(
                    "outbound IPv4 address falls in a forbidden range".into(),
                ));
            }
            let s = v4.to_string();
            Ok((s.clone(), s))
        }
        Host::Ipv6(v6) => {
            if is_forbidden_ssrf_ip(IpAddr::V6(v6)) {
                return Err(ServerError::SsrfBlocked(
                    "outbound IPv6 address falls in a forbidden range".into(),
                ));
            }
            let raw = v6.to_string();
            Ok((raw.clone(), format!("[{raw}]")))
        }
    }
}

/// Resolves `(host, port)` explicitly and rejects the target if ANY returned IP is forbidden.
///
/// # Errors
/// Returns `ServerError::SsrfBlocked` if resolution fails, returns empty, or includes a private/reserved IP.
pub fn resolve_and_pin(host: &str, port: u16) -> Result<SocketAddr, ServerError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| ServerError::SsrfBlocked("DNS resolution failed for outbound host".into()))?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|addr| is_forbidden_ssrf_ip(addr.ip())) {
        return Err(ServerError::SsrfBlocked(
            "outbound DNS resolved to empty or forbidden IP address".into(),
        ));
    }
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| ServerError::SsrfBlocked("no resolved IP available".into()))
}

/// Production DNS-pinned HTTPS client backed by `rustls` (`ring`) and native OS trust roots.
#[derive(Clone)]
pub struct SsrfSafeHttpsClient {
    tls_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for SsrfSafeHttpsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsrfSafeHttpsClient")
            .finish_non_exhaustive()
    }
}

impl SsrfSafeHttpsClient {
    /// Loads system root certificates and builds a `rustls` client configuration once.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if TLS provider or certificate store setup fails.
    pub fn new() -> Result<Self, ServerError> {
        let mut root_store = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
        if root_store.is_empty() {
            return Err(ServerError::Internal(
                "no native root certificates available for outbound HTTPS".into(),
            ));
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ServerError::Internal(format!("TLS protocol config: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Self {
            tls_config: Arc::new(tls_config),
        })
    }

    fn execute(
        &self,
        method: &str,
        raw_url: &str,
        extra_headers: &[(String, String)],
        body: Option<&[u8]>,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<OutboundResponse, ServerError> {
        let validated = validate_https_url(raw_url)?;
        let pinned = resolve_and_pin(&validated.sni_host, validated.port)?;
        let deadline = Instant::now() + timeout;
        let tcp = TcpStream::connect_timeout(&pinned, timeout).map_err(|e| {
            ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: format!("outbound TCP connect failed: {e}"),
                retry_after_secs: None,
            }
        })?;
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "outbound connect exceeded deadline".into(),
                retry_after_secs: None,
            })?;
        tcp.set_read_timeout(Some(rem))
            .map_err(|e| ServerError::Internal(format!("set_read_timeout: {e}")))?;
        tcp.set_write_timeout(Some(rem))
            .map_err(|e| ServerError::Internal(format!("set_write_timeout: {e}")))?;

        let sni = ServerName::try_from(validated.sni_host.clone())
            .map_err(|_| ServerError::SsrfBlocked("invalid TLS server name".into()))?;
        let conn = rustls::ClientConnection::new(Arc::clone(&self.tls_config), sni)
            .map_err(|e| ServerError::Internal(format!("TLS client init: {e}")))?;
        let mut stream = rustls::StreamOwned::new(
            conn,
            DeadlineTcp {
                inner: tcp,
                deadline,
            },
        );

        write_http1_request(&mut stream, method, &validated, extra_headers, body)?;
        read_http1_response(&mut stream, max_bytes)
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
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "outbound deadline exceeded"))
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

impl OutboundHttp for SsrfSafeHttpsClient {
    fn validate_registration_url(&self, raw: &str) -> Result<String, ServerError> {
        let validated = validate_https_url(raw)?;
        let _ = resolve_and_pin(&validated.sni_host, validated.port)?;
        Ok(validated.canonical)
    }

    fn get(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<OutboundResponse, ServerError> {
        self.execute("GET", url, &[], None, max_bytes, timeout)
    }

    fn post_json(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<OutboundResponse, ServerError> {
        self.execute("POST", url, headers, Some(body), max_bytes, timeout)
    }
}

fn write_http1_request<W: Write>(
    stream: &mut W,
    method: &str,
    url: &ValidatedHttpsUrl,
    extra_headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(), ServerError> {
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: envs-server/1\r\nAccept: application/json\r\nConnection: close\r\n",
        url.request_target, url.host_header
    );
    if let Some(payload) = body {
        let _ = write!(head, "Content-Length: {}\r\n", payload.len());
    }
    for (k, v) in extra_headers {
        if k.bytes().any(|b| matches!(b, b'\r' | b'\n' | b':'))
            || v.bytes().any(|b| matches!(b, b'\r' | b'\n'))
        {
            return Err(ServerError::Internal("invalid outbound header".into()));
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|()| match body {
            Some(bytes) => stream.write_all(bytes),
            None => Ok(()),
        })
        .and_then(|()| stream.flush())
        .map_err(|e| ServerError::ServiceUnavailable {
            code: "outbound_failed",
            message: format!("outbound write failed: {e}"),
            retry_after_secs: None,
        })
}

fn read_http1_response<R: Read>(
    stream: &mut R,
    max_bytes: usize,
) -> Result<OutboundResponse, ServerError> {
    let (head_buf, tail) = read_response_head(stream)?;
    let mut hdr_slots = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut hdr_slots);
    let Ok(httparse::Status::Complete(body_offset)) = parsed.parse(&head_buf) else {
        return Err(ServerError::ServiceUnavailable {
            code: "outbound_failed",
            message: "malformed upstream HTTP response".into(),
            retry_after_secs: None,
        });
    };
    let status = parsed.code.unwrap_or(500);
    if (MAX_REDIRECT_START..=MAX_REDIRECT_END).contains(&status) {
        return Err(ServerError::SsrfBlocked(format!(
            "outbound HTTP redirect ({status}) is forbidden"
        )));
    }
    let mut headers = BTreeMap::new();
    for h in parsed.headers.iter() {
        let val = std::str::from_utf8(h.value).unwrap_or("").trim().to_owned();
        headers.insert(h.name.to_ascii_lowercase(), val);
    }
    let mut initial = head_buf[body_offset..].to_vec();
    initial.extend_from_slice(&tail);
    let body = read_bounded_response_body(stream, &headers, initial, max_bytes)?;
    Ok(OutboundResponse {
        status,
        headers,
        body,
    })
}

fn read_response_head<R: Read>(stream: &mut R) -> Result<(Vec<u8>, Vec<u8>), ServerError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let hard_cap = MAX_RESPONSE_HEAD_BYTES.saturating_add(4);
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let tail = buf.split_off(pos + 4);
            return Ok((buf, tail));
        }
        if buf.len() >= hard_cap {
            return Err(ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "upstream response headers exceed size limit".into(),
                retry_after_secs: None,
            });
        }
        let max_read = hard_cap.saturating_sub(buf.len()).min(chunk.len());
        let n =
            stream
                .read(&mut chunk[..max_read])
                .map_err(|e| ServerError::ServiceUnavailable {
                    code: "outbound_failed",
                    message: format!("outbound read failed: {e}"),
                    retry_after_secs: None,
                })?;
        if n == 0 {
            return Err(ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "upstream closed before HTTP headers completed".into(),
                retry_after_secs: None,
            });
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn read_bounded_response_body<R: Read>(
    stream: &mut R,
    headers: &BTreeMap<String, String>,
    initial: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, ServerError> {
    if headers
        .get("transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"))
    {
        return read_chunked_bounded(stream, initial, max_bytes);
    }
    if let Some(len_raw) = headers.get("content-length") {
        let expect: usize = len_raw
            .parse()
            .map_err(|_| ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "invalid upstream Content-Length".into(),
                retry_after_secs: None,
            })?;
        if expect > max_bytes {
            return Err(ServerError::BadRequest {
                code: "response_too_large",
                message: "upstream response body exceeds cap".into(),
            });
        }
        return read_exact_or_bounded(stream, initial, Some(expect), max_bytes);
    }
    read_exact_or_bounded(stream, initial, None, max_bytes)
}

fn read_exact_or_bounded<R: Read>(
    stream: &mut R,
    mut out: Vec<u8>,
    expect_len: Option<usize>,
    max_bytes: usize,
) -> Result<Vec<u8>, ServerError> {
    if out.len() > max_bytes {
        return Err(ServerError::BadRequest {
            code: "response_too_large",
            message: "upstream response body exceeds cap".into(),
        });
    }
    let mut chunk = [0u8; 4096];
    while expect_len.is_none_or(|len| out.len() < len) {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: format!("outbound body read failed: {e}"),
                retry_after_secs: None,
            })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(ServerError::BadRequest {
                code: "response_too_large",
                message: "upstream response body exceeds cap".into(),
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
    if let Some(len) = expect_len {
        if out.len() < len {
            return Err(ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "truncated HTTP response body".into(),
                retry_after_secs: None,
            });
        }
        out.truncate(len);
    }
    Ok(out)
}

fn read_chunked_bounded<R: Read>(
    stream: &mut R,
    mut raw: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, ServerError> {
    let mut buf = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: format!("chunked read failed: {e}"),
                retry_after_secs: None,
            })?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > max_bytes.saturating_add(16 * 1024) {
            return Err(ServerError::BadRequest {
                code: "response_too_large",
                message: "chunked upstream response exceeds cap".into(),
            });
        }
        raw.extend_from_slice(&buf[..n]);
    }
    decode_chunked_bytes(&raw, max_bytes)
}

fn decode_chunked_bytes(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, ServerError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "malformed chunk size header".into(),
                retry_after_secs: None,
            });
        };
        let line = std::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let hex_len = line.split(';').next().unwrap_or("").trim();
        if hex_len.is_empty() || !hex_len.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "invalid chunk size hex".into(),
                retry_after_secs: None,
            });
        }
        let size =
            usize::from_str_radix(hex_len, 16).map_err(|_| ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "invalid chunk size hex".into(),
                retry_after_secs: None,
            })?;
        pos += rel_end + 2;
        if size == 0 {
            if !raw[pos..].starts_with(b"\r\n") {
                return Err(ServerError::ServiceUnavailable {
                    code: "outbound_failed",
                    message: "missing chunked terminator CRLF".into(),
                    retry_after_secs: None,
                });
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(ServerError::BadRequest {
                code: "response_too_large",
                message: "chunked upstream body exceeds cap".into(),
            });
        }
        if pos.saturating_add(size).saturating_add(2) > raw.len() {
            return Err(ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "truncated chunked upstream body".into(),
                retry_after_secs: None,
            });
        }
        if &raw[pos + size..pos + size + 2] != b"\r\n" {
            return Err(ServerError::ServiceUnavailable {
                code: "outbound_failed",
                message: "missing chunk data CRLF".into(),
                retry_after_secs: None,
            });
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
    Err(ServerError::ServiceUnavailable {
        code: "outbound_failed",
        message: "missing terminating chunk in HTTP response".into(),
        retry_after_secs: None,
    })
}

#[cfg(test)]
mod tests {
    use super::{resolve_and_pin, validate_https_url};

    #[test]
    fn rejects_non_https_userinfo_fragments_and_forbidden_ips() {
        for bad in [
            "http://example.com/hook",
            "https://user:pass@example.com/hook",
            "https://example.com/hook#frag",
            "https://example.com/hook#",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.5/hook",
            "https://[::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[fc00::1]/hook",
            "https://2130706433/hook",
        ] {
            assert!(
                validate_https_url(bad).is_err(),
                "expected SSRF rejection for {bad}"
            );
        }
        assert!(resolve_and_pin("127.0.0.1", 443).is_err());
        let ok = validate_https_url("https://hooks.example.com:8443/envs?v=1").unwrap();
        assert_eq!(ok.host_header, "hooks.example.com:8443");
        assert_eq!(ok.request_target, "/envs?v=1");
    }

    #[test]
    fn chunked_decoder_and_head_cap_enforce_strict_framing() {
        use std::io::Cursor;
        use std::io::Read as _;
        use std::net::TcpListener;

        use super::{
            DeadlineTcp, MAX_RESPONSE_HEAD_BYTES, decode_chunked_bytes, read_response_head,
        };

        let ok = decode_chunked_bytes(b"5\r\nhello\r\n0\r\n\r\n", 64).unwrap();
        assert_eq!(ok, b"hello");

        for bad in [
            b"+5\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5\r\nhelloXX0\r\n\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\n".as_slice(),
            b"5\r\nhello\r\n".as_slice(),
        ] {
            assert!(decode_chunked_bytes(bad, 64).is_err());
        }

        let oversized = vec![b'A'; MAX_RESPONSE_HEAD_BYTES + 16];
        assert!(read_response_head(&mut Cursor::new(oversized)).is_err());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let past = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let mut expired = DeadlineTcp {
            inner: stream,
            deadline: past,
        };
        let mut buf = [0u8; 8];
        let err = expired.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
}
