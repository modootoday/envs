use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dryoc::classic::crypto_box::{crypto_box_keypair, crypto_box_seal_open};
use dryoc::constants::CRYPTO_BOX_SEALBYTES;
use envs_ingest::Dialect;
use envs_ingest::profile::{Merge, Rank};
use envs_lua::{
    DnsResolver, HostContext, HttpPolicy, HttpTransport, HttpWireResponse, LayoutFileEntry,
    LayoutProfileDescriptor, LuaValue, PreparedHttpRequest, Sandbox, SandboxConfig, SandboxError,
    ScriptSource, SecretEntry, SecretStore, UreqTransport, is_forbidden_ip,
};

const FAKE_MARKER: &str = "FAKE_TEST_MARKER_948271";
const FAKE_SECOND: &str = "FAKE_SECOND_VAL_731094";

#[derive(Debug)]
struct StaticDns {
    addrs: Vec<SocketAddr>,
    calls: AtomicUsize,
}

impl StaticDns {
    fn single(ip: IpAddr) -> Arc<Self> {
        Arc::new(Self {
            addrs: vec![SocketAddr::new(ip, 443)],
            calls: AtomicUsize::new(0),
        })
    }

    fn many(ips: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self {
            addrs: ips.into_iter().map(|ip| SocketAddr::new(ip, 443)).collect(),
            calls: AtomicUsize::new(0),
        })
    }
}

impl DnsResolver for StaticDns {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, SandboxError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.addrs.clone())
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    addrs: Vec<SocketAddr>,
}

#[derive(Debug)]
struct MockTransport {
    recorded: Mutex<Vec<RecordedRequest>>,
    next_response: Mutex<Result<HttpWireResponse, SandboxError>>,
}

impl MockTransport {
    fn responding(status: u16, headers: BTreeMap<String, String>, body: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            recorded: Mutex::new(Vec::new()),
            next_response: Mutex::new(Ok(HttpWireResponse {
                status,
                headers,
                body: body.to_vec(),
            })),
        })
    }

    fn failing(msg: &str) -> Arc<Self> {
        Arc::new(Self {
            recorded: Mutex::new(Vec::new()),
            next_response: Mutex::new(Err(SandboxError::HttpTransport(msg.to_owned()))),
        })
    }

    fn call_count(&self) -> usize {
        self.recorded.lock().expect("lock").len()
    }

    fn take_last(&self) -> RecordedRequest {
        self.recorded
            .lock()
            .expect("lock")
            .pop()
            .expect("expected recorded HTTP call")
    }
}

impl HttpTransport for MockTransport {
    fn send(
        &self,
        request: &PreparedHttpRequest,
        resolved_addrs: &[SocketAddr],
        _policy: &HttpPolicy,
    ) -> Result<HttpWireResponse, SandboxError> {
        let headers = request
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
            .collect();
        self.recorded.lock().expect("lock").push(RecordedRequest {
            method: request.method.clone(),
            url: request.url.clone(),
            headers,
            body: request.body.as_deref().map_or_else(Vec::new, Clone::clone),
            addrs: resolved_addrs.to_vec(),
        });
        self.next_response.lock().expect("lock").clone()
    }
}

#[derive(Debug)]
struct SlowTransport;

impl HttpTransport for SlowTransport {
    fn send(
        &self,
        _request: &PreparedHttpRequest,
        _resolved_addrs: &[SocketAddr],
        _policy: &HttpPolicy,
    ) -> Result<HttpWireResponse, SandboxError> {
        std::thread::sleep(Duration::from_millis(80));
        Ok(HttpWireResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"done".to_vec(),
        })
    }
}

fn store_with_fake_secrets() -> SecretStore {
    let mut store = SecretStore::new();
    store
        .insert(
            SecretEntry::new(
                "API_KEY",
                3,
                "hmac:sha256:0001",
                FAKE_MARKER.as_bytes().to_vec(),
            )
            .expect("entry 1"),
        )
        .expect("insert 1");
    store
        .insert(
            SecretEntry::new(
                "OTHER_KEY",
                1,
                "hmac:sha256:0002",
                FAKE_SECOND.as_bytes().to_vec(),
            )
            .expect("entry 2"),
        )
        .expect("insert 2");
    store
}

fn eval_host(source: &str, ctx: &HostContext) -> Result<LuaValue, SandboxError> {
    let sandbox = Sandbox::with_defaults().expect("sandbox init");
    let script = ScriptSource::trust_local("cap-test", source.as_bytes());
    sandbox.eval_with_host(&script, ctx).map(|o| o.value)
}

#[test]
fn secret_ref_is_opaque_immutable_and_non_returnable() {
    let store = store_with_fake_secrets();
    let handle = store.handle_for("API_KEY").expect("handle exists");
    assert_eq!(format!("{handle}"), "<redacted>");
    assert_eq!(format!("{handle:?}"), "<redacted>");

    let store_dbg = format!("{store:?}");
    assert!(!store_dbg.contains(FAKE_MARKER));

    let ctx = HostContext::new().with_secrets(store);

    let meta = eval_host(
        r#"
        local ref = host.secret("API_KEY")
        local all = host.list_secrets()
        assert(tostring(ref) == "<redacted>", "tostring must redact")
        assert(getmetatable(ref) == false, "metatable must be locked")
        return {
            name = ref.name,
            version = ref.version,
            digest = ref.digest,
            count = #all,
            first_name = all[1].name,
        }
        "#,
        &ctx,
    )
    .expect("metadata inspection succeeds");

    let LuaValue::Map(map) = meta else {
        panic!("expected map result");
    };
    assert_eq!(
        map.get("name"),
        Some(&LuaValue::String("API_KEY".to_owned()))
    );
    assert_eq!(map.get("version"), Some(&LuaValue::Integer(3)));
    assert_eq!(
        map.get("digest"),
        Some(&LuaValue::String("hmac:sha256:0001".to_owned()))
    );
    assert_eq!(map.get("count"), Some(&LuaValue::Integer(2)));
    // Sorted order from SecretStore::handles()
    assert_eq!(
        map.get("first_name"),
        Some(&LuaValue::String("API_KEY".to_owned()))
    );

    for escape_script in [
        r#"local r = host.secret("API_KEY"); r.name = "HACK""#,
        r#"local r = host.secret("API_KEY"); return r .. "suffix""#,
        r#"return host.secret("API_KEY")"#,
        r#"return { nested = host.secret("API_KEY") }"#,
    ] {
        let err = eval_host(escape_script, &ctx).expect_err("escape attempt must fail");
        assert!(!err.to_string().contains(FAKE_MARKER));
    }
}

#[test]
fn secret_ref_cannot_be_replayed_across_stores() {
    let store_a = store_with_fake_secrets();
    let store_b = store_with_fake_secrets();
    let handle_a = store_a.handle_for("API_KEY").expect("handle exists");
    let err = store_b
        .get_by_handle(&handle_a)
        .expect_err("cross-store replay must be rejected");
    assert!(matches!(err, SandboxError::Runtime(_)));
}

#[test]
fn seal_github_actions_round_trips_and_rejects_weak_keys() {
    let (public_key, secret_key) = crypto_box_keypair();
    let recipient_pk_b64 = STANDARD.encode(public_key);

    let ctx = HostContext::new().with_secrets(store_with_fake_secrets());
    let script = format!(
        r#"
        local ref = host.secret("API_KEY")
        return host.seal_github_actions(ref, "{recipient_pk_b64}")
        "#
    );

    let LuaValue::String(sealed_b64) =
        eval_host(&script, &ctx).expect("seal_github_actions succeeds")
    else {
        panic!("expected sealed base64 string");
    };
    let sealed_bytes = STANDARD.decode(&sealed_b64).expect("valid base64");
    assert_eq!(sealed_bytes.len(), 48 + FAKE_MARKER.len());

    let mut unsealed = vec![0u8; sealed_bytes.len() - CRYPTO_BOX_SEALBYTES];
    crypto_box_seal_open(&mut unsealed, &sealed_bytes, &public_key, &secret_key)
        .expect("recipient secret key unseals ciphertext");
    assert_eq!(unsealed, FAKE_MARKER.as_bytes());

    // Plain Lua strings instead of SecretRef must be rejected.
    let err = eval_host(
        &format!(r#"return host.seal_github_actions("not-a-ref", "{recipient_pk_b64}")"#),
        &ctx,
    )
    .expect_err("plain string input must fail");
    assert!(matches!(err, SandboxError::Runtime(_)));

    // Malformed, wrong length, and low-order X25519 keys must be rejected.
    let low_order_zero = STANDARD.encode([0u8; 32]);
    let low_order_one = STANDARD.encode({
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    });
    let low_order_msb = STANDARD.encode({
        let mut b = [0u8; 32];
        b[31] = 0x80;
        b
    });
    let short_key = STANDARD.encode([7u8; 16]);
    let order_8_a = STANDARD.encode([
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ]);
    let order_8_b = STANDARD.encode([
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ]);
    let order_p_minus_1 = STANDARD.encode({
        let mut b = [0xffu8; 32];
        b[0] = 0xec;
        b[31] = 0x7f;
        b
    });
    let order_p = STANDARD.encode({
        let mut b = [0xffu8; 32];
        b[0] = 0xed;
        b[31] = 0x7f;
        b
    });
    let order_p_plus_1 = STANDARD.encode({
        let mut b = [0xffu8; 32];
        b[0] = 0xee;
        b[31] = 0x7f;
        b
    });
    let mut non_canonical_b64 = STANDARD.encode([7u8; 32]);
    assert!(non_canonical_b64.ends_with("Bwc="));
    non_canonical_b64.replace_range(non_canonical_b64.len() - 2.., "d=");

    for bad_key in [
        "not!base64",
        "",
        &short_key,
        &low_order_zero,
        &low_order_one,
        &low_order_msb,
        &order_8_a,
        &order_8_b,
        &order_p_minus_1,
        &order_p,
        &order_p_plus_1,
        &non_canonical_b64,
    ] {
        let bad_script = format!(
            r#"
            local ref = host.secret("API_KEY")
            return host.seal_github_actions(ref, "{bad_key}")
            "#
        );
        let err = eval_host(&bad_script, &ctx).expect_err("invalid/weak public key must fail");
        assert_eq!(err, SandboxError::InvalidPublicKey);
    }

    // Disabling sealing via HostContext policy enforces CapabilityDenied.
    let disabled_ctx = HostContext::new()
        .with_secrets(store_with_fake_secrets())
        .with_seal_enabled(false);
    let err = eval_host(&script, &disabled_ctx).expect_err("disabled seal capability must fail");
    assert_eq!(err, SandboxError::CapabilityDenied("seal_github_actions"));
}

#[test]
fn http_policy_blocks_wildcards_ip_literals_and_local_domains() {
    for bad_host in [
        "",
        "*.github.com",
        "127.0.0.1",
        "[::1]",
        "localhost",
        "api.localhost",
        "svc.local",
        "meta.internal",
        "api.github.com:443",
        "api.github.com.",
        "api.github.com/path",
        "2130706433",
        "singlelabel",
        "router.home.arpa",
        "hidden.onion",
        "example.test",
        "bad.invalid",
    ] {
        assert!(
            HttpPolicy::default().allow_host(bad_host).is_err(),
            "bad allowed_hosts entry must be rejected"
        );
    }
    assert!(HttpPolicy::default().allow_host("API.GitHub.COM").is_ok());
}

#[test]
fn http_denies_by_default_and_blocks_ssrf_urls_before_dns() {
    let script = r#"
        return host.http({ url = "https://api.github.com/zen" })
    "#;
    let err = eval_host(script, &HostContext::new()).expect_err("default HTTP must be denied");
    assert_eq!(err, SandboxError::CapabilityDenied("http"));

    let policy = HttpPolicy::default()
        .allow_host("api.github.com")
        .expect("valid host");
    let dns = StaticDns::single(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    let transport = MockTransport::responding(200, BTreeMap::new(), b"{}");
    let ctx = HostContext::new()
        .with_http_policy(policy)
        .with_dns_resolver(dns.clone())
        .with_http_transport(transport.clone());

    for bad_url in [
        "http://api.github.com/zen",
        "https://127.0.0.1/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/admin",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://user:pass@api.github.com/",
        "https://@api.github.com/",
        "https://api.github.com:8443/",
        "https://api.github.com./",
        "https://api.cloudflare.com/client/v4",
        "https://localhost/",
    ] {
        let req_script = format!(r#"return host.http({{ url = "{bad_url}" }})"#);
        let err = eval_host(&req_script, &ctx).expect_err("SSRF/unlisted URL must fail pre-DNS");
        assert!(matches!(err, SandboxError::HttpDenied(_)));
    }
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
    assert_eq!(transport.call_count(), 0);
}

#[test]
fn http_blocks_forbidden_resolved_ips_prior_to_transport() {
    let policy = HttpPolicy::default()
        .allow_host("api.github.com")
        .expect("valid host");
    let transport = MockTransport::responding(200, BTreeMap::new(), b"ok");

    let forbidden_ips: Vec<Vec<IpAddr>> = vec![
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
        vec![IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))],
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
        vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5))],
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
        vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        vec![IpAddr::V6("fc00::1".parse().expect("ula"))],
        vec![IpAddr::V6("fe80::1".parse().expect("link-local"))],
        vec![IpAddr::V6(
            "::ffff:169.254.169.254".parse().expect("mapped"),
        )],
        vec![IpAddr::V6("64:ff9b::127.0.0.1".parse().expect("nat64"))],
        vec![IpAddr::V6("2002:7f00:0001::".parse().expect("6to4"))],
        vec![IpAddr::V6(
            "::ffff:0:127.0.0.1".parse().expect("rfc2765-lo"),
        )],
        vec![IpAddr::V6(
            "::ffff:0:169.254.169.254".parse().expect("rfc2765-imds"),
        )],
        vec![IpAddr::V6("3fff::1".parse().expect("rfc9637"))],
        vec![IpAddr::V6("5f00::1".parse().expect("srv6"))],
        vec![IpAddr::V6("2001:20::1".parse().expect("orchidv2"))],
        // Mixed list with one public and one private address must also fail closed.
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ],
    ];

    for addrs in forbidden_ips {
        assert!(addrs.iter().copied().any(is_forbidden_ip));
        let dns = StaticDns::many(addrs);
        let ctx = HostContext::new()
            .with_http_policy(policy.clone())
            .with_dns_resolver(dns)
            .with_http_transport(transport.clone());
        let err = eval_host(
            r#"return host.http({ url = "https://api.github.com/zen" })"#,
            &ctx,
        )
        .expect_err("private/forbidden resolved IP must be refused");
        assert!(matches!(err, SandboxError::HttpDenied(_)));
    }
    assert_eq!(transport.call_count(), 0);
}

#[test]
fn http_refuses_redirects_smuggling_headers_and_crlf_secrets() {
    let policy = HttpPolicy::default()
        .allow_host("api.github.com")
        .expect("valid host");
    let dns = StaticDns::single(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));

    let mut redir_headers = BTreeMap::new();
    redir_headers.insert(
        "location".to_owned(),
        "https://evil.example/steal".to_owned(),
    );
    let redirect_transport = MockTransport::responding(302, redir_headers, b"redirecting");

    let redir_ctx = HostContext::new()
        .with_http_policy(policy.clone())
        .with_dns_resolver(dns.clone())
        .with_http_transport(redirect_transport.clone());
    let err = eval_host(
        r#"return host.http({ url = "https://api.github.com/redirect" })"#,
        &redir_ctx,
    )
    .expect_err("HTTP 302 must be refused");
    assert!(matches!(err, SandboxError::HttpDenied(_)));
    assert_eq!(redirect_transport.call_count(), 1);

    let ok_transport = MockTransport::responding(200, BTreeMap::new(), b"{}");
    let mut store = SecretStore::new();
    store
        .insert(
            SecretEntry::new(
                "CRLF_SECRET",
                1,
                "hmac:sha256:bad",
                b"val\r\nX-Inject: 1".to_vec(),
            )
            .expect("entry"),
        )
        .expect("insert");
    let strict_ctx = HostContext::new()
        .with_secrets(store)
        .with_http_policy(policy)
        .with_dns_resolver(dns)
        .with_http_transport(ok_transport.clone());

    for bad_req in [
        r#"return host.http({ url = "https://api.github.com/", method = "TRACE" })"#,
        r#"return host.http({ url = "https://api.github.com/", headers = { Host = "evil.com" } })"#,
        r#"return host.http({ url = "https://api.github.com/", headers = { ["Transfer-Encoding"] = "chunked" } })"#,
        r#"return host.http({ url = "https://api.github.com/", headers = { Authorization = "{secret:CRLF_SECRET}" } })"#,
        r#"return host.http({ url = "https://api.github.com/", method = "GET", body = "abc" })"#,
        r#"return host.http({ url = "https://api.github.com/", method = "POST", body = "a", json = { b = 1 } })"#,
    ] {
        let err = eval_host(bad_req, &strict_ctx).expect_err("smuggling/bad request must fail");
        assert!(matches!(err, SandboxError::HttpDenied(_)));
    }
    assert_eq!(ok_transport.call_count(), 0);
}

#[test]
fn http_substitutes_secrets_in_rust_and_redacts_echoes_and_errors() {
    let policy = HttpPolicy::default()
        .allow_host("api.cloudflare.com")
        .expect("valid host");
    let dns = StaticDns::single(IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)));

    let mut echo_hdr = BTreeMap::new();
    echo_hdr.insert("x-echo".to_owned(), format!("prefix-{FAKE_MARKER}-suffix"));
    let echo_body = format!(r#"{{"status":"ok","echo":"{FAKE_MARKER}"}}"#);
    let transport = MockTransport::responding(200, echo_hdr, echo_body.as_bytes());

    let ctx = HostContext::new()
        .with_secrets(store_with_fake_secrets())
        .with_http_policy(policy.clone())
        .with_dns_resolver(dns.clone())
        .with_http_transport(transport.clone());

    let script = r#"
        local ref = host.secret("API_KEY")
        local resp = host.http({
            url = "https://api.cloudflare.com/client/v4/accounts/acct/workers/scripts/app/secrets",
            method = "PUT",
            headers = {
                Authorization = "Bearer {secret:OTHER_KEY}",
            },
            json = {
                name = "API_KEY",
                text = ref,
                type = "secret_text",
            },
        })
        return {
            status = resp.status,
            echo_hdr = resp.headers["x-echo"],
            body = resp.body,
        }
    "#;

    let LuaValue::Map(out) = eval_host(script, &ctx).expect("http PUT succeeds") else {
        panic!("expected map");
    };
    assert_eq!(out.get("status"), Some(&LuaValue::Integer(200)));
    assert_eq!(
        out.get("echo_hdr"),
        Some(&LuaValue::String("prefix-<redacted>-suffix".to_owned()))
    );
    assert_eq!(
        out.get("body"),
        Some(&LuaValue::String(
            r#"{"status":"ok","echo":"<redacted>"}"#.to_owned()
        ))
    );

    let sent = transport.take_last();
    assert_eq!(sent.method, "PUT");
    assert_eq!(
        sent.url,
        "https://api.cloudflare.com/client/v4/accounts/acct/workers/scripts/app/secrets"
    );
    assert_eq!(
        sent.addrs,
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)),
            443
        )]
    );
    assert_eq!(
        sent.headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {FAKE_SECOND}").as_str())
    );
    assert_eq!(
        sent.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let wire_json: serde_json::Value =
        serde_json::from_slice(&sent.body).expect("wire body is valid JSON");
    assert_eq!(wire_json["name"], "API_KEY");
    assert_eq!(wire_json["text"], FAKE_MARKER);
    assert_eq!(wire_json["type"], "secret_text");

    // Errors containing secret bytes must also be scrubbed before reaching Lua or Rust callers.
    let failing_transport = MockTransport::failing(&format!("upstream rejected {FAKE_MARKER}"));
    let err_ctx = HostContext::new()
        .with_secrets(store_with_fake_secrets())
        .with_http_policy(policy)
        .with_dns_resolver(dns)
        .with_http_transport(failing_transport);
    let err = eval_host(
        r#"return host.http({ url = "https://api.cloudflare.com/test" })"#,
        &err_ctx,
    )
    .expect_err("transport error expected");
    assert!(!err.to_string().contains(FAKE_MARKER));
    assert!(err.to_string().contains("<redacted>"));
}

#[test]
fn http_enforces_size_and_request_count_limits_without_tripping_lua_cpu_budget() {
    let mut policy = HttpPolicy::default()
        .allow_host("api.github.com")
        .expect("valid host");
    policy.max_response_bytes = 16;
    policy.max_request_bytes = 16;
    policy.max_requests = 2;

    let dns = StaticDns::single(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    let small_transport = MockTransport::responding(200, BTreeMap::new(), b"ok");
    let ctx = HostContext::new()
        .with_http_policy(policy.clone())
        .with_dns_resolver(dns.clone())
        .with_http_transport(small_transport);

    // Pre-DNS request preparation failures also consume slots (closes secret length oracle).
    let oracle_err = eval_host(
        r#"
        pcall(host.http, { url = "https://api.github.com/a", method = "POST", body = "012345678901234567" })
        pcall(host.http, { url = "https://api.github.com/b", method = "POST", body = "012345678901234567" })
        return host.http({ url = "https://api.github.com/c" })
        "#,
        &ctx,
    )
    .expect_err("3rd call after oversized body attempts must hit max_requests=2");
    assert_eq!(
        oracle_err,
        SandboxError::HttpDenied("HTTP request budget (2) exceeded".to_owned())
    );

    let err_budget = eval_host(
        r#"
        host.http({ url = "https://api.github.com/1" })
        host.http({ url = "https://api.github.com/2" })
        return host.http({ url = "https://api.github.com/3" })
        "#,
        &ctx,
    )
    .expect_err("3rd request exceeds max_requests=2");
    assert!(matches!(err_budget, SandboxError::HttpDenied(_)));

    let big_resp_transport = MockTransport::responding(200, BTreeMap::new(), b"012345678901234567");
    let big_ctx = HostContext::new()
        .with_http_policy(policy)
        .with_dns_resolver(dns.clone())
        .with_http_transport(big_resp_transport);
    let err_resp = eval_host(
        r#"return host.http({ url = "https://api.github.com/big" })"#,
        &big_ctx,
    )
    .expect_err("oversized response rejected");
    assert!(matches!(err_resp, SandboxError::HttpDenied(_)));

    // Blocking transport slower than Lua VM wall budget must not trigger TimeLimitExceeded.
    let tight_vm = Sandbox::new(SandboxConfig {
        max_duration: Duration::from_millis(40),
        ..SandboxConfig::default()
    })
    .expect("tight sandbox");
    let slow_ctx = HostContext::new()
        .with_http_policy(
            HttpPolicy::default()
                .allow_host("api.github.com")
                .expect("valid host"),
        )
        .with_dns_resolver(dns)
        .with_http_transport(Arc::new(SlowTransport));
    let outcome = tight_vm
        .eval_with_host(
            &ScriptSource::trust_local(
                "slow-http",
                br#"return host.http({ url = "https://api.github.com/slow" }).body"#,
            ),
            &slow_ctx,
        )
        .expect("paused Lua budget should allow HTTP wait");
    assert_eq!(outcome.value, LuaValue::String("done".to_owned()));
}

#[test]
fn real_ureq_transport_smoke_blocks_ssrf_without_sockets() {
    let policy = HttpPolicy::default()
        .allow_host("api.github.com")
        .expect("valid host");
    let ctx = HostContext::new()
        .with_http_policy(policy)
        .with_http_transport(Arc::new(UreqTransport::new()));

    for url in [
        "http://127.0.0.1/",
        "https://127.0.0.1/",
        "https://evil.example/",
    ] {
        let script = format!(r#"return host.http({{ url = "{url}" }})"#);
        let err = eval_host(&script, &ctx).expect_err("UreqTransport smoke SSRF must fail pre-DNS");
        assert!(matches!(err, SandboxError::HttpDenied(_)));
    }
}

#[test]
fn host_layout_bridge_json_decode_and_readonly_protection() {
    let sandbox = Sandbox::with_defaults().expect("sandbox init");
    let ctx = HostContext::new();

    let desc_val = sandbox
        .eval_with_host(
            &ScriptSource::trust_local(
                "layout-info",
                br#"
                local names = host.layout.list()
                local wrangler = host.layout.describe("wrangler")
                local missing = host.layout.describe("nonexistent-profile")
                local decoded = host.json_decode('{"ok":true,"items":[1,2]}')
                return {
                    count = #names,
                    wrangler_name = wrangler.name,
                    has_targets = #wrangler.targets >= 1,
                    missing_is_nil = (missing == nil),
                    decoded_ok = decoded.ok,
                    decoded_second = decoded.items[2],
                }
                "#,
            ),
            &ctx,
        )
        .expect("layout info succeeds")
        .value;

    let LuaValue::Map(m) = desc_val else {
        panic!("expected map");
    };
    assert_eq!(
        m.get("wrangler_name"),
        Some(&LuaValue::String("wrangler".to_owned()))
    );
    assert_eq!(m.get("has_targets"), Some(&LuaValue::Bool(true)));
    assert_eq!(m.get("missing_is_nil"), Some(&LuaValue::Bool(true)));
    assert_eq!(m.get("decoded_ok"), Some(&LuaValue::Bool(true)));
    assert_eq!(m.get("decoded_second"), Some(&LuaValue::Integer(2)));

    // Mutating host or host.layout must fail under both luau and lua54.
    for mutation in [
        "host.http = function() end",
        "host.layout.list = function() end",
        "host.extra = 1",
    ] {
        let err = eval_host(mutation, &ctx).expect_err("mutating host table must fail");
        assert!(matches!(err, SandboxError::Runtime(_)));
    }
}

#[test]
fn host_layout_descriptor_validation_and_json_decode_bounds() {
    let sandbox = Sandbox::with_defaults().expect("sandbox init");
    let ctx = HostContext::new();

    // Valid custom layout profile script returns validated LayoutProfileDescriptor.
    let descriptor = sandbox
        .eval_layout_profile(
            &ScriptSource::trust_local(
                "custom-layout",
                br#"
                return {
                    rank = "below",
                    merge = "first",
                    files = {
                        ".env",
                        { path = ".env.local", dialect = "dotenv16", required = true },
                    },
                }
                "#,
            ),
            &ctx,
        )
        .expect("valid layout descriptor");
    assert_eq!(
        descriptor,
        LayoutProfileDescriptor {
            rank: Rank::Below,
            merge: Merge::First,
            files: vec![
                LayoutFileEntry {
                    path: ".env".to_owned(),
                    dialect: Dialect::Dotenv16,
                    required: false,
                },
                LayoutFileEntry {
                    path: ".env.local".to_owned(),
                    dialect: Dialect::Dotenv16,
                    required: true,
                },
            ],
        }
    );

    // Path traversal or unknown dialect in layout profile fails closed.
    for bad_layout in [
        r#"return { files = { "../secret" } }"#,
        r#"return { files = { "/etc/passwd" } }"#,
        r#"return { files = { "sub\\file" } }"#,
        r#"return { files = { "C:env" } }"#,
        "return { files = { \".env\\n\" } }",
        r"return { files = {} }",
        r#"return { files = { { path = ".env", dialect = "unknown-dialect" } } }"#,
    ] {
        let err = sandbox
            .eval_layout_profile(
                &ScriptSource::trust_local("bad-layout", bad_layout.as_bytes()),
                &ctx,
            )
            .expect_err("bad layout path/config must fail");
        assert!(matches!(err, SandboxError::LayoutError(_)));
    }

    // host.json_decode honors max_output_depth.
    let shallow_vm = Sandbox::new(SandboxConfig {
        max_output_depth: 2,
        ..SandboxConfig::default()
    })
    .expect("shallow sandbox");
    let err = shallow_vm
        .eval_with_host(
            &ScriptSource::trust_local(
                "deep-json",
                br#"return host.json_decode('{"a":{"b":{"c":1}}}')"#,
            ),
            &ctx,
        )
        .expect_err("excessive JSON depth must fail");
    assert_eq!(err, SandboxError::OutputDepthExceeded { limit: 2 });
}

#[test]
fn redacts_short_encoded_and_non_utf8_secret_echoes() {
    let mut store = SecretStore::new();
    let short_val = b"p@5w0";
    let tiny_exact = b"abc";
    let raw_bytes: &[u8] = &[0xff, 0x00, 0xab, 0xcd, 0xef];
    store
        .insert(SecretEntry::new("SHORT", 1, "h1", short_val).expect("short"))
        .expect("insert short");
    store
        .insert(SecretEntry::new("TINY", 1, "h2", tiny_exact).expect("tiny"))
        .expect("insert tiny");
    store
        .insert(SecretEntry::new("RAW_BIN", 1, "h3", raw_bytes).expect("bin"))
        .expect("insert bin");

    let short_pct = "p%405w0";
    let bin_b64 = STANDARD.encode(raw_bytes);
    let bin_pct = "%FF%00%AB%CD%EF";
    let body = format!(
        r#"{{"s":"{}","p":"{short_pct}","b":"{bin_b64}","bp":"{bin_pct}"}}"#,
        "p@5w0"
    );

    let mut hdrs = BTreeMap::new();
    hdrs.insert("x-tiny".to_owned(), "abc".to_owned());

    let policy = HttpPolicy::default()
        .allow_host("api.github.com")
        .expect("valid host");
    let dns = StaticDns::single(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    let transport = MockTransport::responding(200, hdrs, body.as_bytes());
    let ctx = HostContext::new()
        .with_secrets(store)
        .with_http_policy(policy)
        .with_dns_resolver(dns)
        .with_http_transport(transport);

    let LuaValue::Map(out) = eval_host(
        r#"
        local r = host.http({ url = "https://api.github.com/echo" })
        return { body = r.body, tiny = r.headers["x-tiny"] }
        "#,
        &ctx,
    )
    .expect("http echo returns redacted") else {
        panic!("expected map");
    };
    assert_eq!(
        out.get("tiny"),
        Some(&LuaValue::String("<redacted>".to_owned()))
    );
    let Some(LuaValue::String(redacted_body)) = out.get("body") else {
        panic!("expected body string");
    };
    assert_eq!(
        redacted_body,
        r#"{"s":"<redacted>","p":"<redacted>","b":"<redacted>","bp":"<redacted>"}"#
    );
}
