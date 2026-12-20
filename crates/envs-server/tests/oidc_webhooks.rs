//! Integration tests for Hub v2 OIDC JWKS auth, `set_scope` 404 boundaries, control plane,
//! `402 sync_paused` owner carve-out, and SSRF-hardened async webhook delivery.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use rusqlite::Connection;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use envs_core::op::State;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::random;
use envs_store::{PutOptions, Session, TrustStore};

use envs_server::error::now_utc_ms;
use envs_server::outbound::{OutboundHttp, OutboundResponse, validate_https_url};
use envs_server::protocol::{
    RequestSignParams, decode_lower_hex_fixed, parse_uuidv7_strict, request_signing_input,
    verify_webhook_signature,
};
use envs_server::{HubApp, RunningServer, ServerConfig, ServerError};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("envs_p7_oidc_{tag}_{}_{}", std::process::id(), id));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug)]
struct CapturedPost {
    url: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct MockState {
    gets: BTreeMap<String, (u16, String, Vec<u8>)>,
    get_hits: BTreeMap<String, usize>,
    post_scripts: BTreeMap<String, VecDeque<Result<u16, ServerError>>>,
    posts: Vec<CapturedPost>,
}

#[derive(Debug, Clone)]
struct MockOutbound {
    state: Arc<Mutex<MockState>>,
}

impl MockOutbound {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState {
                gets: BTreeMap::new(),
                get_hits: BTreeMap::new(),
                post_scripts: BTreeMap::new(),
                posts: Vec::new(),
            })),
        }
    }

    fn set_get(&self, url: &str, status: u16, cache_control: &str, json_body: &Value) {
        let bytes = serde_json::to_vec(json_body).unwrap();
        self.state
            .lock()
            .unwrap()
            .gets
            .insert(url.to_owned(), (status, cache_control.to_owned(), bytes));
    }

    fn get_hits(&self, url: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .get_hits
            .get(url)
            .copied()
            .unwrap_or(0)
    }

    fn script_posts(&self, url: &str, outcomes: Vec<Result<u16, ServerError>>) {
        self.state
            .lock()
            .unwrap()
            .post_scripts
            .insert(url.to_owned(), outcomes.into());
    }

    fn posts(&self) -> Vec<CapturedPost> {
        self.state.lock().unwrap().posts.clone()
    }
}

impl OutboundHttp for MockOutbound {
    fn validate_registration_url(&self, raw: &str) -> Result<String, ServerError> {
        Ok(validate_https_url(raw)?.canonical)
    }

    fn get(
        &self,
        url: &str,
        _max_bytes: usize,
        _timeout: Duration,
    ) -> Result<OutboundResponse, ServerError> {
        let _ = validate_https_url(url)?;
        let mut guard = self.state.lock().unwrap();
        *guard.get_hits.entry(url.to_owned()).or_insert(0) += 1;
        let Some((status, cc, body)) = guard.gets.get(url).cloned() else {
            return Ok(OutboundResponse {
                status: 404,
                headers: BTreeMap::new(),
                body: Vec::new(),
            });
        };
        let mut headers = BTreeMap::new();
        if !cc.is_empty() {
            headers.insert("cache-control".into(), cc);
        }
        Ok(OutboundResponse {
            status,
            headers,
            body,
        })
    }

    fn post_json(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        _max_bytes: usize,
        _timeout: Duration,
    ) -> Result<OutboundResponse, ServerError> {
        let _ = validate_https_url(url)?;
        let mut hdr_map = BTreeMap::new();
        for (k, v) in headers {
            hdr_map.insert(k.to_ascii_lowercase(), v.clone());
        }
        let mut guard = self.state.lock().unwrap();
        guard.posts.push(CapturedPost {
            url: url.to_owned(),
            headers: hdr_map,
            body: body.to_vec(),
        });
        let outcome = guard
            .post_scripts
            .get_mut(url)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Ok(200));
        outcome.map(|status| OutboundResponse {
            status,
            headers: BTreeMap::new(),
            body: Vec::new(),
        })
    }
}

fn uuid_to_str(u: &[u8; 16]) -> String {
    let h = hex_lower(u);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn make_cfg(data_root: &Path, allowed: BTreeSet<String>) -> ServerConfig {
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(random::bytes().unwrap());
    ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_root: data_root.to_path_buf(),
        hub_id: "hub-oidc-test".into(),
        hub_origin: "http://127.0.0.1:1".into(),
        hub_authority: "127.0.0.1:1".into(),
        hub_key_id: "k-1".into(),
        hub_ed25519_seed: envs_crypto::Key32::from_bytes(*seed),
        previous_key: None,
        max_request_bytes: 4 * 1024 * 1024,
        allowed_genesis_signers: allowed,
        internal_refresh_secret: Some(Zeroizing::new("sec-p3".into())),
        nonce_cache_capacity: 64,
        worker_threads: 4,
        clock_skew_secs: 60,
    }
}

fn start_mock_server(
    data_root: &Path,
    owner_fp: &str,
    outbound: &Arc<dyn OutboundHttp>,
) -> (RunningServer, String) {
    let mut allowed = BTreeSet::new();
    allowed.insert(owner_fp.to_owned());
    let probe_app = HubApp::open_with_outbound(
        make_cfg(data_root, allowed.clone()),
        outbound,
        Duration::from_millis(10),
    )
    .unwrap();
    let probe = RunningServer::bind_and_serve("127.0.0.1:0", &probe_app).unwrap();
    let auth = format!("127.0.0.1:{}", probe.local_addr().port());
    probe.stop();

    let mut cfg = make_cfg(data_root, allowed);
    auth.clone_into(&mut cfg.bind_addr);
    cfg.hub_origin = format!("http://{auth}");
    auth.clone_into(&mut cfg.hub_authority);
    let app = HubApp::open_with_outbound(cfg, outbound, Duration::from_millis(10)).unwrap();
    let srv = RunningServer::bind_and_serve(&auth, &app).unwrap();
    (srv, auth)
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (u16, Value) {
    let (st, raw) = http_req_raw(addr, method, target, headers, body);
    let val = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (st, val)
}

fn http_req_raw(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    let mut raw = format!(
        "{method} {target} HTTP/1.1\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(k);
        raw.push_str(": ");
        raw.push_str(v);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");
    let _ = s.write_all(raw.as_bytes());
    let _ = s.write_all(body);
    let _ = s.flush();
    let mut resp = Vec::new();
    match s.read_to_end(&mut resp) {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) && !resp.is_empty() => {}
        Err(e) => panic!("read HTTP response failed: {e}"),
    }
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&resp[..sep]).unwrap();
    let st: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (st, resp[sep + 4..].to_vec())
}

fn sign_headers(
    signer: &Identity,
    auth: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    cat_id: Option<&str>,
) -> Vec<(String, String)> {
    let ts = envs_server::error::format_utc_rfc3339_ms(now_utc_ms().unwrap()).unwrap();
    let nonce = format!("n_{:014}", COUNTER.fetch_add(1, Ordering::Relaxed));
    let bsha = sha256(body);
    let params = RequestSignParams {
        host_authority: auth,
        method,
        path,
        query,
        body_sha256: &bsha,
        timestamp: &ts,
        nonce: &nonce,
        catalog_id: cat_id,
    };
    let sig = hex_lower(&signer.sign(&request_signing_input(&params).unwrap()));
    vec![
        ("Host".into(), auth.to_owned()),
        ("X-Envs-Signer".into(), signer.fingerprint()),
        ("X-Envs-Timestamp".into(), ts),
        ("X-Envs-Nonce".into(), nonce),
        ("X-Envs-Signature".into(), sig),
        ("Content-Type".into(), "application/json".into()),
    ]
}

fn signed_json(
    addr: SocketAddr,
    signer: &Identity,
    auth: &str,
    method: &str,
    path: &str,
    cat_id: Option<&str>,
    body: &Value,
) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).unwrap();
    let h = sign_headers(signer, auth, method, path, "", &bytes, cat_id);
    http_req(addr, method, path, &h, &bytes)
}

fn signed_get(
    addr: SocketAddr,
    signer: &Identity,
    auth: &str,
    path: &str,
    query: &str,
    cat_id: &str,
) -> (u16, Value) {
    let h = sign_headers(signer, auth, "GET", path, query, &[], Some(cat_id));
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    http_req(addr, "GET", &target, &h, &[])
}

struct World {
    hdir: ScratchDir,
    _cdir: ScratchDir,
    owner: Identity,
    writer: Identity,
    reader: Identity,
    mock: Arc<MockOutbound>,
    srv: RunningServer,
    auth: String,
    origin: String,
    sess: Session,
    cat_id: String,
    set_api_id: String,
    blob_api_live: String,
    blob_api_destroyed: String,
    blob_billing_live: String,
}

fn setup_world(tag: &str) -> World {
    let hdir = ScratchDir::new(&format!("h-{tag}"));
    let cdir = ScratchDir::new(&format!("c-{tag}"));
    let owner = Identity::generate().unwrap();
    let writer = Identity::generate().unwrap();
    let reader = Identity::generate().unwrap();
    let mock = Arc::new(MockOutbound::new());
    let outbound: Arc<dyn OutboundHttp> = mock.clone();
    let (srv, auth) = start_mock_server(hdir.path(), &owner.fingerprint(), &outbound);
    let trust = TrustStore::new(&cdir.path().join("t")).unwrap();
    let mut sess = Session::create(&cdir.path().join("c.db"), &owner, "o", trust).unwrap();
    let w_fp = sess
        .identity_add(
            &owner,
            &writer.x25519_public(),
            &writer.ed25519_public(),
            envs_core::op::Role::Writer,
            "w",
        )
        .unwrap();
    let _ = sess
        .identity_add(
            &owner,
            &reader.x25519_public(),
            &reader.ed25519_public(),
            envs_core::op::Role::Reader,
            "r",
        )
        .unwrap();
    let set_api = sess.set_create(&owner, "prod.api", &[&w_fp]).unwrap();
    let _ = sess.set_create(&owner, "prod.billing", &[&w_fp]).unwrap();
    seed_secrets(&mut sess, &owner);
    upload_seeded_catalog(srv.local_addr(), &owner, &auth, &mut sess);

    World {
        hdir,
        _cdir: cdir,
        owner,
        writer,
        reader,
        mock,
        srv,
        origin: format!("http://{auth}"),
        auth,
        cat_id: uuid_to_str(&sess.state().catalog_id),
        set_api_id: uuid_to_str(&set_api),
        blob_api_live: find_secret_blob(&sess, "prod.api", false),
        blob_api_destroyed: find_secret_blob(&sess, "prod.api", true),
        blob_billing_live: find_secret_blob(&sess, "prod.billing", false),
        sess,
    }
}

fn seed_secrets(sess: &mut Session, owner: &Identity) {
    let put = PutOptions::default();
    let _ = sess
        .version_put(owner, "prod.api", "API_LIVE", b"v-live", &put)
        .unwrap();
    let _ = sess
        .version_put(owner, "prod.api", "API_DEAD", b"v-dead", &put)
        .unwrap();
    let _ = sess
        .version_put(owner, "prod.billing", "BILL_LIVE", b"v-bill", &put)
        .unwrap();
}

fn upload_seeded_catalog(addr: SocketAddr, owner: &Identity, auth: &str, sess: &mut Session) {
    let rows = sess.catalog().rows().unwrap();
    let cat_id = uuid_to_str(&sess.state().catalog_id);
    let gh = hex_lower(&sess.state().genesis_hash);
    let create_body = json!({
        "catalog_id": cat_id,
        "entry_b64": B64.encode(&rows[0].entry),
        "signature": hex_lower(&rows[0].sig),
    });
    assert_eq!(
        signed_json(
            addr,
            owner,
            auth,
            "POST",
            "/v2/catalogs",
            None,
            &create_body
        )
        .0,
        201
    );
    let mut blobs = Vec::new();
    for h in sess.state().referenced_blobs() {
        if let Some(bytes) = sess.catalog().blob(&h).unwrap() {
            blobs.push(json!({ "sha256": hex_lower(&h), "bytes_b64": B64.encode(&bytes) }));
        }
    }
    let append_entries: Vec<Value> = rows[1..]
        .iter()
        .map(|r| json!({ "entry_b64": B64.encode(&r.entry), "signature": hex_lower(&r.sig) }))
        .collect();
    let body = json!({
        "expected_head_seq": 1,
        "expected_head_hash": gh,
        "entries": append_entries,
        "blobs": blobs,
    });
    let ep = format!("/v2/catalogs/{cat_id}/entries");
    assert_eq!(
        signed_json(addr, owner, auth, "POST", &ep, Some(&cat_id), &body).0,
        200
    );

    let prev_seq = sess.state().head_seq();
    let prev_hash = hex_lower(&sess.state().head_hash());
    sess.version_state(owner, "prod.api", "API_DEAD", 1, State::Destroyed, None)
        .unwrap();
    let destroy_row = sess.catalog().rows().unwrap().pop().unwrap();
    let destroy_body = json!({
        "expected_head_seq": prev_seq,
        "expected_head_hash": prev_hash,
        "entries": [{ "entry_b64": B64.encode(&destroy_row.entry), "signature": hex_lower(&destroy_row.sig) }],
        "blobs": [],
    });
    assert_eq!(
        signed_json(addr, owner, auth, "POST", &ep, Some(&cat_id), &destroy_body).0,
        200
    );
}

fn find_secret_blob(sess: &Session, set_name: &str, want_destroyed: bool) -> String {
    let set_id = sess.state().set_by_name(set_name).unwrap().id;
    let ver = sess
        .state()
        .secrets
        .values()
        .filter(|s| s.set_id == set_id)
        .find(|s| (s.versions[0].state == State::Destroyed) == want_destroyed)
        .unwrap();
    hex_lower(&ver.versions[0].payload_hash)
}

fn sign_es256_jwt(kp: &EcdsaKeyPair, kid: &str, claims: &Value) -> String {
    let hdr = B64URL.encode(serde_json::to_vec(&json!({ "alg": "ES256", "kid": kid })).unwrap());
    let pay = B64URL.encode(serde_json::to_vec(claims).unwrap());
    let input = format!("{hdr}.{pay}");
    let sig = kp.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    format!("{input}.{}", B64URL.encode(sig.as_ref()))
}

fn sign_eddsa_jwt(id: &Identity, kid: &str, claims: &Value) -> String {
    let hdr = B64URL.encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "kid": kid })).unwrap());
    let pay = B64URL.encode(serde_json::to_vec(claims).unwrap());
    let input = format!("{hdr}.{pay}");
    let sig = id.sign(input.as_bytes());
    format!("{input}.{}", B64URL.encode(sig))
}

fn es256_jwk(kp: &EcdsaKeyPair, kid: &str) -> Value {
    let pub_bytes = kp.public_key().as_ref();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "use": "sig",
        "alg": "ES256",
        "x": B64URL.encode(&pub_bytes[1..33]),
        "y": B64URL.encode(&pub_bytes[33..65]),
    })
}

fn gen_p256_pair() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

fn bearer_hdr(auth: &str, tok: &str) -> Vec<(String, String)> {
    vec![
        ("Host".into(), auth.to_owned()),
        ("Authorization".into(), format!("Bearer {tok}")),
    ]
}

#[test]
fn oidc_es256_and_eddsa_jwks_cache_rotation_and_set_scope() {
    let w = setup_world("oidc-ok");
    let addr = w.srv.local_addr();
    let now_s = now_utc_ms().unwrap() / 1000;
    let aud = format!("{}/v2/catalogs/{}", w.origin, w.cat_id);
    let cf_iss = "https://oidc.cloudflare.com/accounts/acc-1";
    let cf_jwks = "https://oidc.cloudflare.com/accounts/acc-1/jwks";
    let p256_k1 = gen_p256_pair();
    let p256_k2 = gen_p256_pair();
    w.mock.set_get(
        "https://oidc.cloudflare.com/accounts/acc-1/.well-known/openid-configuration",
        200,
        "max-age=600",
        &json!({ "issuer": cf_iss, "jwks_uri": cf_jwks }),
    );
    w.mock.set_get(
        cf_jwks,
        200,
        "max-age=300",
        &json!({ "keys": [es256_jwk(&p256_k1, "k1")] }),
    );

    let bind_ep = format!("/v2/catalogs/{}/oidc-bindings", w.cat_id);
    let bind_body = json!({
        "provider": "cloudflare_oidc",
        "issuer": cf_iss,
        "subject": "worker:api-prod",
        "set_scope": [w.set_api_id],
    });
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "POST",
            &bind_ep,
            Some(&w.cat_id),
            &bind_body
        )
        .0,
        201
    );

    let tok1 = sign_es256_jwt(
        &p256_k1,
        "k1",
        &json!({ "iss": cf_iss, "sub": "worker:api-prod", "aud": aud, "exp": now_s + 120 }),
    );
    assert_oidc_set_scope_boundary(&w, &tok1);
    assert_eq!(w.mock.get_hits(cf_jwks), 1);

    let tok2 = sign_es256_jwt(
        &p256_k2,
        "k2",
        &json!({ "iss": cf_iss, "sub": "worker:api-prod", "aud": aud, "exp": now_s + 120 }),
    );
    w.mock.set_get(
        cf_jwks,
        200,
        "max-age=300",
        &json!({ "keys": [es256_jwk(&p256_k2, "k2")] }),
    );
    let head_ep = format!("/v2/catalogs/{}/head", w.cat_id);
    assert_eq!(
        http_req(addr, "GET", &head_ep, &bearer_hdr(&w.auth, &tok2), &[]).0,
        401
    );
    assert_eq!(w.mock.get_hits(cf_jwks), 1);

    verify_github_eddsa(&w, &aud, now_s, &bind_ep);
    w.srv.stop();
}

fn assert_oidc_set_scope_boundary(w: &World, tok: &str) {
    let addr = w.srv.local_addr();
    let hdr = bearer_hdr(&w.auth, tok);
    assert_eq!(
        http_req(
            addr,
            "GET",
            &format!("/v2/catalogs/{}/head", w.cat_id),
            &hdr,
            &[]
        )
        .0,
        200
    );
    assert_eq!(
        http_req(
            addr,
            "GET",
            &format!("/v2/catalogs/{}/entries", w.cat_id),
            &hdr,
            &[]
        )
        .0,
        200
    );
    let live_ep = format!("/v2/catalogs/{}/blobs/{}", w.cat_id, w.blob_api_live);
    let out_ep = format!("/v2/catalogs/{}/blobs/{}", w.cat_id, w.blob_billing_live);
    let dead_ep = format!("/v2/catalogs/{}/blobs/{}", w.cat_id, w.blob_api_destroyed);
    let miss_ep = format!("/v2/catalogs/{}/blobs/{}", w.cat_id, "00".repeat(32));
    assert_eq!(http_req_raw(addr, "GET", &live_ep, &hdr, &[]).0, 200);
    assert_eq!(http_req(addr, "GET", &out_ep, &hdr, &[]).0, 404);
    assert_eq!(http_req(addr, "GET", &dead_ep, &hdr, &[]).0, 404);
    assert_eq!(http_req(addr, "GET", &miss_ep, &hdr, &[]).0, 404);
}

fn verify_github_eddsa(w: &World, aud: &str, now_s: i64, bind_ep: &str) {
    let gh_iss = "https://token.actions.githubusercontent.com";
    let gh_jwks = "https://token.actions.githubusercontent.com/.well-known/jwks";
    let gh_id = Identity::generate().unwrap();
    w.mock.set_get(
        "https://token.actions.githubusercontent.com/.well-known/openid-configuration",
        200,
        "max-age=600",
        &json!({ "issuer": gh_iss, "jwks_uri": gh_jwks }),
    );
    let jwk = json!({
        "kty": "OKP", "crv": "Ed25519", "kid": "gh-1", "use": "sig", "alg": "EdDSA",
        "x": B64URL.encode(gh_id.ed25519_public()),
    });
    w.mock
        .set_get(gh_jwks, 200, "max-age=300", &json!({ "keys": [jwk] }));
    let body = json!({
        "provider": "github_actions",
        "issuer": gh_iss,
        "claims": {
            "repository_id": "42",
            "repository_owner_id": "7",
            "job_workflow_ref": "org/repo/.github/workflows/deploy.yml@refs/heads/main",
        },
        "set_scope": [w.set_api_id],
    });
    assert_eq!(
        signed_json(
            w.srv.local_addr(),
            &w.owner,
            &w.auth,
            "POST",
            bind_ep,
            Some(&w.cat_id),
            &body
        )
        .0,
        201
    );
    let tok = sign_eddsa_jwt(
        &gh_id,
        "gh-1",
        &json!({
            "iss": gh_iss, "aud": aud, "exp": now_s + 120,
            "repository_id": "42", "repository_owner_id": "7",
            "job_workflow_ref": "org/repo/.github/workflows/deploy.yml@refs/heads/main",
        }),
    );
    let ep = format!("/v2/catalogs/{}/blobs/{}", w.cat_id, w.blob_api_live);
    assert_eq!(
        http_req_raw(
            w.srv.local_addr(),
            "GET",
            &ep,
            &bearer_hdr(&w.auth, &tok),
            &[]
        )
        .0,
        200
    );
}

#[test]
fn oidc_negative_cases_and_route_restrictions() {
    let w = setup_world("oidc-neg");
    let addr = w.srv.local_addr();
    let now_s = now_utc_ms().unwrap() / 1000;
    let aud = format!("{}/v2/catalogs/{}", w.origin, w.cat_id);
    let cf_iss = "https://oidc.cloudflare.com/accounts/acc-2/federated";
    let cf_jwks = "https://oidc.cloudflare.com/accounts/acc-2/federated/jwks";
    let kp = gen_p256_pair();
    w.mock.set_get(
        "https://oidc.cloudflare.com/accounts/acc-2/federated/.well-known/openid-configuration",
        200,
        "max-age=600",
        &json!({ "issuer": cf_iss, "jwks_uri": cf_jwks }),
    );
    w.mock.set_get(
        cf_jwks,
        200,
        "max-age=300",
        &json!({ "keys": [es256_jwk(&kp, "f1")] }),
    );
    let bind_ep = format!("/v2/catalogs/{}/oidc-bindings", w.cat_id);
    let bind_body = json!({
        "provider": "cloudflare_federated", "issuer": cf_iss,
        "subject": "worker:deploy", "set_scope": [w.set_api_id],
    });
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "POST",
            &bind_ep,
            Some(&w.cat_id),
            &bind_body
        )
        .0,
        201
    );

    assert_rejected_jwt_variants(&w, &kp, cf_iss, &aud, now_s);
    let valid = sign_es256_jwt(
        &kp,
        "f1",
        &json!({ "iss": cf_iss, "sub": "worker:deploy", "aud": aud, "iat": now_s, "exp": now_s + 120 }),
    );
    assert_dual_auth_and_non_read_denied(&w, &valid, &bind_ep);
    w.srv.stop();
}

fn assert_rejected_jwt_variants(w: &World, kp: &EcdsaKeyPair, iss: &str, aud: &str, now_s: i64) {
    let addr = w.srv.local_addr();
    let head_ep = format!("/v2/catalogs/{}/head", w.cat_id);
    let pay_bytes = serde_json::to_vec(
        &json!({"iss": iss, "sub": "worker:deploy", "aud": aud, "exp": now_s + 60}),
    )
    .unwrap();
    let none_tok = format!(
        "{}.{}.",
        B64URL.encode(b"{\"alg\":\"none\"}"),
        B64URL.encode(pay_bytes)
    );
    let hs_tok = format!(
        "{}.{}.sig",
        B64URL.encode(b"{\"alg\":\"HS256\"}"),
        B64URL.encode(b"{}")
    );
    let bad_aud = sign_es256_jwt(
        kp,
        "f1",
        &json!({ "iss": iss, "sub": "worker:deploy", "aud": "https://other.hub/v2/catalogs/x", "exp": now_s + 60, "iat": now_s }),
    );
    let expired = sign_es256_jwt(
        kp,
        "f1",
        &json!({ "iss": iss, "sub": "worker:deploy", "aud": aud, "exp": now_s - 60 }),
    );
    let future_nbf = sign_es256_jwt(
        kp,
        "f1",
        &json!({ "iss": iss, "sub": "worker:deploy", "aud": aud, "exp": now_s + 200, "nbf": now_s + 120, "iat": now_s }),
    );
    let long_fed = sign_es256_jwt(
        kp,
        "f1",
        &json!({ "iss": iss, "sub": "worker:deploy", "aud": aud, "iat": now_s, "exp": now_s + 600 }),
    );
    let missing_iat = sign_es256_jwt(
        kp,
        "f1",
        &json!({ "iss": iss, "sub": "worker:deploy", "aud": aud, "exp": now_s + 120 }),
    );
    let future_iat = sign_es256_jwt(
        kp,
        "f1",
        &json!({ "iss": iss, "sub": "worker:deploy", "aud": aud, "iat": now_s + 120, "exp": now_s + 240 }),
    );
    let crit_hdr = format!(
        "{}.{}.",
        B64URL.encode(b"{\"alg\":\"ES256\",\"kid\":\"f1\",\"crit\":[\"exp\"]}"),
        B64URL.encode(serde_json::to_vec(&json!({ "iss": iss, "sub": "worker:deploy", "aud": aud, "iat": now_s, "exp": now_s + 60 })).unwrap())
    );
    let crit_empty_hdr = format!(
        "{}.{}.sig",
        B64URL.encode(b"{\"alg\":\"ES256\",\"kid\":\"f1\",\"crit\":[]}"),
        B64URL.encode(serde_json::to_vec(&json!({ "iss": iss, "sub": "worker:deploy", "aud": aud, "iat": now_s, "exp": now_s + 60 })).unwrap())
    );
    let preview_sub = sign_es256_jwt(
        kp,
        "f1",
        &json!({ "iss": iss, "sub": "worker:deploy:preview:pr1", "aud": aud, "iat": now_s, "exp": now_s + 120 }),
    );

    for (tok, expect) in [
        (none_tok, 401),
        (hs_tok, 401),
        (bad_aud, 401),
        (expired, 401),
        (future_nbf, 401),
        (long_fed, 401),
        (missing_iat, 401),
        (future_iat, 401),
        (crit_hdr, 401),
        (crit_empty_hdr, 401),
        (preview_sub, 403),
    ] {
        assert_eq!(
            http_req(addr, "GET", &head_ep, &bearer_hdr(&w.auth, &tok), &[]).0,
            expect
        );
    }
    assert_failed_jwks_respects_cooldown(w, kp, aud, now_s);
}

fn assert_failed_jwks_respects_cooldown(w: &World, kp: &EcdsaKeyPair, aud: &str, now_s: i64) {
    let broken_iss = "https://broken-idp.example.test";
    let broken_disc = "https://broken-idp.example.test/.well-known/openid-configuration";
    w.mock.set_get(broken_disc, 500, "", &json!({}));
    let bind_ep = format!("/v2/catalogs/{}/oidc-bindings", w.cat_id);
    assert_eq!(
        signed_json(
            w.srv.local_addr(),
            &w.owner,
            &w.auth,
            "POST",
            &bind_ep,
            Some(&w.cat_id),
            &json!({
                "provider": "generic",
                "issuer": broken_iss,
                "subject": "broken-runner",
                "set_scope": [w.set_api_id],
            }),
        )
        .0,
        201
    );
    let tok = sign_es256_jwt(
        kp,
        "b1",
        &json!({ "iss": broken_iss, "sub": "broken-runner", "aud": aud, "exp": now_s + 120 }),
    );
    let head_ep = format!("/v2/catalogs/{}/head", w.cat_id);
    let hdr = bearer_hdr(&w.auth, &tok);
    assert_eq!(
        http_req(w.srv.local_addr(), "GET", &head_ep, &hdr, &[]).0,
        401
    );
    assert_eq!(
        http_req(w.srv.local_addr(), "GET", &head_ep, &hdr, &[]).0,
        401
    );
    assert_eq!(w.mock.get_hits(broken_disc), 1);
}

fn assert_dual_auth_and_non_read_denied(w: &World, valid_tok: &str, bind_ep: &str) {
    let addr = w.srv.local_addr();
    let head_ep = format!("/v2/catalogs/{}/head", w.cat_id);
    let mut dual_h = sign_headers(&w.owner, &w.auth, "GET", &head_ep, "", &[], Some(&w.cat_id));
    dual_h.push(("Authorization".into(), format!("Bearer {valid_tok}")));
    assert_eq!(http_req(addr, "GET", &head_ep, &dual_h, &[]).0, 400);

    let hdr = bearer_hdr(&w.auth, valid_tok);
    for (method, path) in [
        ("POST", format!("/v2/catalogs/{}/entries", w.cat_id)),
        ("GET", format!("/v2/catalogs/{}/metadata", w.cat_id)),
        ("GET", format!("/v2/catalogs/{}/audit", w.cat_id)),
        (
            "PUT",
            format!("/v2/catalogs/{}/schedules/{}", w.cat_id, w.set_api_id),
        ),
        ("GET", bind_ep.to_owned()),
        ("POST", bind_ep.to_owned()),
        ("GET", format!("/v2/catalogs/{}/webhooks", w.cat_id)),
        ("POST", format!("/v2/catalogs/{}/webhooks", w.cat_id)),
    ] {
        assert_eq!(http_req(addr, method, &path, &hdr, b"{}").0, 401);
    }
}

#[test]
fn control_plane_crud_roles_and_sync_paused_carve_out() {
    let w = setup_world("ctrl-pause");
    let addr = w.srv.local_addr();
    let sched_ep = format!("/v2/catalogs/{}/schedules/{}", w.cat_id, w.set_api_id);
    assert_eq!(
        signed_json(
            addr,
            &w.writer,
            &w.auth,
            "PUT",
            &sched_ep,
            Some(&w.cat_id),
            &json!({ "interval_days": 30, "warn_days": 7 })
        )
        .0,
        403
    );
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "PUT",
            &sched_ep,
            Some(&w.cat_id),
            &json!({ "interval_days": 0, "warn_days": 0 })
        )
        .0,
        400
    );
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "PUT",
            &sched_ep,
            Some(&w.cat_id),
            &json!({ "interval_days": 30, "warn_days": 30 })
        )
        .0,
        400
    );
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "PUT",
            &sched_ep,
            Some(&w.cat_id),
            &json!({ "interval_days": 30, "warn_days": 7 })
        )
        .0,
        200
    );

    let (st, meta) = signed_get(
        addr,
        &w.reader,
        &w.auth,
        &format!("/v2/catalogs/{}/metadata", w.cat_id),
        "",
        &w.cat_id,
    );
    assert_eq!(st, 200);
    assert_eq!(meta["set_count"].as_u64(), Some(2));
    assert_eq!(meta["schedules"].as_array().unwrap().len(), 1);
    assert!(!meta.to_string().contains("API_LIVE"));

    let bind_ep = format!("/v2/catalogs/{}/oidc-bindings", w.cat_id);
    let (bst, bind_json) = signed_json(
        addr,
        &w.owner,
        &w.auth,
        "POST",
        &bind_ep,
        Some(&w.cat_id),
        &json!({
            "provider": "generic", "issuer": "https://idp.example.test",
            "subject": "runner-1", "set_scope": [w.set_api_id],
        }),
    );
    assert_eq!(bst, 201);
    let binding_id = bind_json["binding_id"].as_str().unwrap().to_owned();

    let hook_ep = format!("/v2/catalogs/{}/webhooks", w.cat_id);
    let (hst, hook_json) = signed_json(
        addr,
        &w.owner,
        &w.auth,
        "POST",
        &hook_ep,
        Some(&w.cat_id),
        &json!({
            "url": "https://hooks.example.test/pause", "events": ["entitlement.paused"],
        }),
    );
    assert_eq!(hst, 201);
    let webhook_id = hook_json["webhook_id"].as_str().unwrap().to_owned();

    assert_paused_carve_out(&w, &sched_ep, &bind_ep, &binding_id, &hook_ep, &webhook_id);
    w.srv.stop();
}

fn assert_paused_carve_out(
    w: &World,
    sched_ep: &str,
    bind_ep: &str,
    binding_id: &str,
    hook_ep: &str,
    webhook_id: &str,
) {
    let addr = w.srv.local_addr();
    let pause_bytes =
        serde_json::to_vec(&json!({ "catalog_id": w.cat_id, "sync_paused": true })).unwrap();
    let mut pause_h = sign_headers(
        &w.owner,
        &w.auth,
        "POST",
        "/v2/entitlements/refresh",
        "",
        &pause_bytes,
        None,
    );
    pause_h.push(("X-Envs-Internal-Secret".into(), "sec-p3".into()));
    assert_eq!(
        http_req(
            addr,
            "POST",
            "/v2/entitlements/refresh",
            &pause_h,
            &pause_bytes
        )
        .0,
        200
    );

    let o_tok = sign_es256_jwt(
        &gen_p256_pair(),
        "x",
        &json!({ "iss": "https://idp.example.test", "sub": "runner-1", "aud": format!("{}/v2/catalogs/{}", w.origin, w.cat_id), "exp": now_utc_ms().unwrap() / 1000 + 60 }),
    );
    assert_eq!(
        http_req(
            addr,
            "GET",
            &format!("/v2/catalogs/{}/head", w.cat_id),
            &bearer_hdr(&w.auth, &o_tok),
            &[]
        )
        .0,
        402
    );

    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "PUT",
            sched_ep,
            Some(&w.cat_id),
            &json!({ "interval_days": 14, "warn_days": 3 })
        )
        .0,
        402
    );
    assert_eq!(signed_json(addr, &w.owner, &w.auth, "POST", bind_ep, Some(&w.cat_id), &json!({ "provider": "generic", "issuer": "https://idp.example.test", "subject": "runner-2", "set_scope": [w.set_api_id] })).0, 402);
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "POST",
            hook_ep,
            Some(&w.cat_id),
            &json!({ "url": "https://hooks.example.test/x", "events": ["entry.appended"] })
        )
        .0,
        402
    );

    assert_eq!(
        signed_get(
            addr,
            &w.owner,
            &w.auth,
            &format!("/v2/catalogs/{}/metadata", w.cat_id),
            "",
            &w.cat_id
        )
        .0,
        200
    );
    assert_paused_reads_and_deletes(w, bind_ep, binding_id, hook_ep, webhook_id);
}

fn assert_paused_reads_and_deletes(
    w: &World,
    bind_ep: &str,
    binding_id: &str,
    hook_ep: &str,
    webhook_id: &str,
) {
    let addr = w.srv.local_addr();
    assert_eq!(
        signed_get(
            addr,
            &w.owner,
            &w.auth,
            &format!("/v2/catalogs/{}/audit", w.cat_id),
            "limit=50",
            &w.cat_id
        )
        .0,
        200
    );
    assert_eq!(
        signed_get(
            addr,
            &w.writer,
            &w.auth,
            &format!("/v2/catalogs/{}/audit", w.cat_id),
            "",
            &w.cat_id
        )
        .0,
        403
    );
    assert_eq!(
        signed_get(addr, &w.owner, &w.auth, bind_ep, "", &w.cat_id).0,
        200
    );
    assert_eq!(
        signed_get(addr, &w.owner, &w.auth, hook_ep, "", &w.cat_id).0,
        200
    );

    let del_b = format!("{bind_ep}/{binding_id}");
    let del_h = format!("{hook_ep}/{webhook_id}");
    let del_bind_hdr = sign_headers(
        &w.owner,
        &w.auth,
        "DELETE",
        &del_b,
        "",
        &[],
        Some(&w.cat_id),
    );
    assert_eq!(http_req(addr, "DELETE", &del_b, &del_bind_hdr, &[]).0, 200);
    let del_hook_hdr = sign_headers(
        &w.owner,
        &w.auth,
        "DELETE",
        &del_h,
        "",
        &[],
        Some(&w.cat_id),
    );
    assert_eq!(http_req(addr, "DELETE", &del_h, &del_hook_hdr, &[]).0, 200);
}

#[test]
fn webhooks_write_only_secret_ssrf_and_async_delivery() {
    let mut w = setup_world("wh-async");
    let addr = w.srv.local_addr();
    let hook_ep = format!("/v2/catalogs/{}/webhooks", w.cat_id);
    assert_webhook_ssrf_blocks(addr, &w.owner, &w.auth, &w.cat_id, &hook_ep);

    let ok_url = "https://hooks.example.test/events";
    w.mock.script_posts(ok_url, vec![Ok(500), Ok(202), Ok(200)]);
    let (st, created) = signed_json(
        addr,
        &w.owner,
        &w.auth,
        "POST",
        &hook_ep,
        Some(&w.cat_id),
        &json!({ "url": ok_url, "events": ["entry.appended", "entitlement.paused"] }),
    );
    assert_eq!(st, 201);
    let sec_hex = created["secret"].as_str().unwrap().to_owned();
    assert_eq!(sec_hex.len(), 64);

    let redir_url = "https://hooks.example.test/redirect";
    w.mock.script_posts(
        redir_url,
        vec![Err(ServerError::SsrfBlocked("redirect".into()))],
    );
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "POST",
            &hook_ep,
            Some(&w.cat_id),
            &json!({ "url": redir_url, "events": ["entry.appended"] })
        )
        .0,
        201
    );

    let (_, list_val) = signed_get(addr, &w.owner, &w.auth, &hook_ep, "", &w.cat_id);
    assert!(!list_val.to_string().contains(&sec_hex));
    let conn = Connection::open(w.hdir.path().join("v2/control.sqlite")).unwrap();
    let enc_blob: Vec<u8> = conn
        .query_row(
            "SELECT secret_enc FROM webhooks WHERE webhook_id = ?1",
            [created["webhook_id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        !enc_blob
            .windows(sec_hex.len())
            .any(|win| win == sec_hex.as_bytes())
    );

    trigger_webhook_events_and_verify(&mut w, ok_url, redir_url, &sec_hex);
    w.srv.stop();
}

fn assert_webhook_ssrf_blocks(
    addr: SocketAddr,
    owner: &Identity,
    auth: &str,
    cat_id: &str,
    hook_ep: &str,
) {
    for bad in [
        "http://hooks.example.test/insecure",
        "https://127.0.0.1/loopback",
        "https://169.254.169.254/latest",
        "https://user:pass@hooks.example.test/creds",
        "https://[::ffff:127.0.0.1]/mapped",
    ] {
        let (st, env) = signed_json(
            addr,
            owner,
            auth,
            "POST",
            hook_ep,
            Some(cat_id),
            &json!({ "url": bad, "events": ["entry.appended"] }),
        );
        assert_eq!(
            (st, env["error"]["code"].as_str()),
            (400, Some("ssrf_blocked"))
        );
    }
}

fn trigger_webhook_events_and_verify(w: &mut World, ok_url: &str, redir_url: &str, sec_hex: &str) {
    let addr = w.srv.local_addr();
    let prev_hash = hex_lower(&w.sess.state().head_hash());
    let prev_seq = w.sess.state().head_seq();
    let _ = w
        .sess
        .version_put(
            &w.owner,
            "prod.api",
            "WH_KEY",
            b"val-wh",
            &PutOptions::default(),
        )
        .unwrap();
    let r = w.sess.catalog().rows().unwrap().pop().unwrap();
    let envs_core::op::Op::VersionPut { payload_hash, .. } =
        envs_core::op::decode_entry(&r.entry).unwrap().ops[0]
    else {
        panic!()
    };
    let blob = w.sess.catalog().blob(&payload_hash).unwrap().unwrap();
    let app_body = json!({
        "expected_head_seq": prev_seq,
        "expected_head_hash": prev_hash,
        "entries": [{ "entry_b64": B64.encode(&r.entry), "signature": hex_lower(&r.sig) }],
        "blobs": [{ "sha256": hex_lower(&payload_hash), "bytes_b64": B64.encode(&blob) }],
    });
    assert_eq!(
        signed_json(
            addr,
            &w.owner,
            &w.auth,
            "POST",
            &format!("/v2/catalogs/{}/entries", w.cat_id),
            Some(&w.cat_id),
            &app_body
        )
        .0,
        200
    );

    let pause_bytes =
        serde_json::to_vec(&json!({ "catalog_id": w.cat_id, "sync_paused": true })).unwrap();
    let mut pause_h = sign_headers(
        &w.owner,
        &w.auth,
        "POST",
        "/v2/entitlements/refresh",
        "",
        &pause_bytes,
        None,
    );
    pause_h.push(("X-Envs-Internal-Secret".into(), "sec-p3".into()));
    assert_eq!(
        http_req(
            addr,
            "POST",
            "/v2/entitlements/refresh",
            &pause_h,
            &pause_bytes
        )
        .0,
        200
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && w.mock.posts().len() < 4 {
        thread::sleep(Duration::from_millis(20));
    }
    let posts = w.mock.posts();
    let ok_posts: Vec<&CapturedPost> = posts.iter().filter(|p| p.url == ok_url).collect();
    assert_eq!(ok_posts.len(), 3);
    assert_eq!(posts.iter().filter(|p| p.url == redir_url).count(), 1);

    let sec_bytes: [u8; 32] = decode_lower_hex_fixed(sec_hex).unwrap();
    let events: Vec<&str> = ok_posts
        .iter()
        .filter_map(|p| p.headers.get("x-envs-webhook-event").map(String::as_str))
        .collect();
    assert!(events.contains(&"entry.appended") && events.contains(&"entitlement.paused"));
    for post in ok_posts {
        let ev_id = post.headers.get("x-envs-webhook-id").unwrap();
        assert!(parse_uuidv7_strict(ev_id).is_ok());
        let ts = post.headers.get("x-envs-webhook-timestamp").unwrap();
        let sig = post.headers.get("x-envs-webhook-signature").unwrap();
        assert!(verify_webhook_signature(&sec_bytes, ts, &post.body, sig).is_ok());
    }

    let (_, audit) = signed_get(
        addr,
        &w.owner,
        &w.auth,
        &format!("/v2/catalogs/{}/audit", w.cat_id),
        "limit=100",
        &w.cat_id,
    );
    let audit_str = audit.to_string();
    assert!(audit_str.contains("webhook.delivered") && audit_str.contains("webhook.failed"));
}
