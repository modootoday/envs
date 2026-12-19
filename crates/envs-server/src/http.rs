//! Bounded blocking HTTP/1.1 listener and worker pool for Hub v2.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use crate::error::ServerError;
use crate::handlers::{HttpRequest, HttpResponse, HubApp};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const QUEUE_CAPACITY: usize = 256;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Running Hub v2 HTTP/1.1 server handle with bounded worker pool and clean shutdown.
#[derive(Debug)]
pub struct RunningServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_handle: Option<thread::JoinHandle<()>>,
    worker_handles: Vec<thread::JoinHandle<()>>,
}

impl RunningServer {
    /// Binds to `bind_addr` (supports `"127.0.0.1:0"` in tests) and starts serving requests.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if binding or spawning workers fails.
    pub fn bind_and_serve(bind_addr: &str, app: &HubApp) -> Result<Self, ServerError> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| ServerError::Internal(format!("bind {bind_addr}: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| ServerError::Internal(format!("set_nonblocking: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| ServerError::Internal(format!("local_addr: {e}")))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel::<TcpStream>(QUEUE_CAPACITY);
        let shared_rx = Arc::new(Mutex::new(rx));

        let worker_count = app.config().worker_threads.max(1);
        let mut worker_handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let rx_clone = Arc::clone(&shared_rx);
            let app_clone = app.clone();
            let stop = Arc::clone(&shutdown);
            worker_handles.push(thread::spawn(move || {
                worker_loop(&rx_clone, &app_clone, &stop);
            }));
        }

        let stop_accept = Arc::clone(&shutdown);
        let accept_handle = thread::spawn(move || accept_loop(&listener, &tx, &stop_accept));

        Ok(Self {
            addr,
            shutdown,
            accept_handle: Some(accept_handle),
            worker_handles,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals listener and workers to shut down and joins threads cleanly.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.join();
        }
        for handle in self.worker_handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_loop(listener: &TcpListener, tx: &mpsc::SyncSender<TcpStream>, shutdown: &AtomicBool) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(mpsc::TrySendError::Full(mut rejected)) = tx.try_send(stream) {
                    let _ = write_simple_error(&mut rejected, 503, "server_busy", "server busy");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn worker_loop(rx: &Arc<Mutex<mpsc::Receiver<TcpStream>>>, app: &HubApp, shutdown: &AtomicBool) {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let next = {
            let Ok(guard) = rx.lock() else {
                break;
            };
            guard.recv_timeout(Duration::from_millis(25))
        };
        match next {
            Ok(stream) => handle_connection(stream, app),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

struct HttpReadError(u16, &'static str, String);

type HeaderParseResult = Result<(BTreeMap<String, String>, usize), HttpReadError>;

fn handle_connection(mut stream: TcpStream, app: &HubApp) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let resp = match read_http_request(&mut stream, app.config().max_request_bytes) {
        Ok(req) => app.handle(&req),
        Err(HttpReadError(status, code, msg)) => {
            let _ = write_simple_error(&mut stream, status, code, &msg);
            lingering_close(&mut stream);
            return;
        }
    };
    let _ = write_http_response(&mut stream, &resp);
}

fn lingering_close(stream: &mut TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut drain = [0u8; 4096];
    for _ in 0..16 {
        match stream.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpReadError> {
    let mut head_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&head_buf) {
            break pos;
        }
        if head_buf.len() >= MAX_HEADER_BYTES {
            return Err(HttpReadError(
                400,
                "invalid_request",
                "HTTP headers exceed limit".into(),
            ));
        }
        let n = stream.read(&mut tmp).map_err(|_| {
            HttpReadError(400, "invalid_request", "failed reading HTTP request".into())
        })?;
        if n == 0 {
            return Err(HttpReadError(
                400,
                "invalid_request",
                "unexpected EOF in headers".into(),
            ));
        }
        head_buf.extend_from_slice(&tmp[..n]);
    };

    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut parsed = httparse::Request::new(&mut raw_headers);
    let httparse::Status::Complete(_) = parsed
        .parse(&head_buf[..header_end])
        .map_err(|_| HttpReadError(400, "invalid_request", "malformed HTTP/1.1 request".into()))?
    else {
        return Err(HttpReadError(
            400,
            "invalid_request",
            "incomplete HTTP request head".into(),
        ));
    };

    let method = parsed
        .method
        .ok_or_else(|| HttpReadError(400, "invalid_request", "missing method".into()))?
        .to_owned();
    let target = parsed
        .path
        .ok_or_else(|| HttpReadError(400, "invalid_request", "missing target".into()))?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.to_owned(), String::new()),
    };

    let (headers, expected_len) = parse_header_map(parsed.headers, max_body_bytes)?;

    let already = &head_buf[header_end..];
    if already.len() > expected_len {
        return Err(HttpReadError(
            400,
            "invalid_request",
            "extra trailing request bytes".into(),
        ));
    }
    let mut body = Vec::with_capacity(expected_len);
    body.extend_from_slice(already);
    while body.len() < expected_len {
        let remain = expected_len - body.len();
        let take = remain.min(tmp.len());
        let n = stream
            .read(&mut tmp[..take])
            .map_err(|_| HttpReadError(400, "invalid_request", "incomplete request body".into()))?;
        if n == 0 {
            return Err(HttpReadError(
                400,
                "invalid_request",
                "unexpected EOF in request body".into(),
            ));
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn parse_header_map(
    raw_headers: &[httparse::Header<'_>],
    max_body_bytes: usize,
) -> HeaderParseResult {
    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    for h in raw_headers {
        let name = h.name.to_ascii_lowercase();
        if name == "transfer-encoding" {
            return Err(HttpReadError(
                400,
                "invalid_request",
                "Transfer-Encoding is not supported".into(),
            ));
        }
        let val = std::str::from_utf8(h.value)
            .map_err(|_| {
                HttpReadError(400, "invalid_request", "non-UTF-8 HTTP header value".into())
            })?
            .trim()
            .to_owned();
        if name == "content-length" {
            if headers.contains_key(&name) {
                return Err(HttpReadError(
                    400,
                    "invalid_request",
                    "duplicate Content-Length header".into(),
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpReadError(
                    400,
                    "invalid_request",
                    "invalid Content-Length header".into(),
                ));
            }
            let len: usize = val.parse().map_err(|_| {
                HttpReadError(
                    400,
                    "invalid_request",
                    "invalid Content-Length header".into(),
                )
            })?;
            content_length = Some(len);
        }
        if (name == "host" || name.starts_with("x-envs-") || name == "authorization")
            && headers.contains_key(&name)
        {
            return Err(HttpReadError(
                400,
                "invalid_request",
                format!("duplicate critical header {name}"),
            ));
        }
        headers.insert(name, val);
    }

    let expected_len = content_length.unwrap_or(0);
    if expected_len > max_body_bytes {
        return Err(HttpReadError(
            413,
            "payload_too_large",
            "request body exceeds maximum allowed size".into(),
        ));
    }
    Ok((headers, expected_len))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let reason = status_reason(resp.status);
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        resp.status,
        reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn write_simple_error(
    stream: &mut TcpStream,
    status: u16,
    code: &str,
    message: &str,
) -> std::io::Result<()> {
    let body =
        format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{message}\"}}}}").into_bytes();
    write_http_response(
        stream,
        &HttpResponse {
            status,
            content_type: "application/json",
            extra_headers: Vec::new(),
            body,
        },
    )
}

const fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}
