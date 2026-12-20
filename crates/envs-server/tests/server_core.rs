//! End-to-end TCP and storage integration tests for `envs-server` Hub v2 core (PR 2).

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use envs_core::op::{Op, Role, RoleChange, State, Uuid, decode_entry};
use envs_crypto::Key32;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::entry_hash;
use envs_store::file::LogRow;
use envs_store::{PutOptions, RotateOptions, Session, TrustStore};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use envs_server::error::{format_utc_rfc3339_ms, now_utc_ms};
use envs_server::protocol::{
    LastSeenReceipt, ReceiptData, ReceiptExpectation, RequestSignParams, decode_lower_hex_fixed,
    request_signing_input, verify_receipt_continuity, verify_receipt_signature,
};
use envs_server::{HubApp, RunningServer, ServerConfig, SignedReceipt};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("envs-srv-{tag}-{}-{id}", std::process::id()));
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

fn uuid_str(u: &Uuid) -> String {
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

fn make_cfg(
    data_root: &Path,
    allowed: BTreeSet<String>,
    secret: Option<&str>,
    nonce_cap: usize,
) -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_root: data_root.to_path_buf(),
        hub_id: "hub-int-1".into(),
        hub_origin: "http://127.0.0.1:0".into(),
        hub_authority: "127.0.0.1".into(),
        hub_key_id: "hub-k1".into(),
        hub_ed25519_seed: Key32::from_bytes([0x55; 32]),
        previous_key: None,
        max_request_bytes: 4 * 1024 * 1024,
        allowed_genesis_signers: allowed,
        internal_refresh_secret: secret.map(|s| Zeroizing::new(s.to_owned())),
        nonce_cache_capacity: nonce_cap,
        worker_threads: 4,
        clock_skew_secs: 60,
    }
}

fn start_server_at(
    data_root: &Path,
    allowed: BTreeSet<String>,
    secret: Option<&str>,
    nonce_cap: usize,
    authority: &str,
) -> (RunningServer, String, [u8; 32]) {
    let mut cfg = make_cfg(data_root, allowed, secret, nonce_cap);
    authority.clone_into(&mut cfg.bind_addr);
    cfg.hub_origin = format!("http://{authority}");
    authority.clone_into(&mut cfg.hub_authority);
    let app = HubApp::open(cfg).unwrap();
    let hub_pk = app.keyring().public_key();
    let srv = RunningServer::bind_and_serve(authority, &app).unwrap();
    (srv, authority.to_owned(), hub_pk)
}

fn start_server(
    data_root: &Path,
    allowed: BTreeSet<String>,
    secret: Option<&str>,
    nonce_cap: usize,
) -> (RunningServer, String, [u8; 32]) {
    let probe = RunningServer::bind_and_serve(
        "127.0.0.1:0",
        &HubApp::open(make_cfg(data_root, allowed.clone(), secret, nonce_cap)).unwrap(),
    )
    .unwrap();
    let authority = format!("127.0.0.1:{}", probe.local_addr().port());
    probe.stop();
    start_server_at(data_root, allowed, secret, nonce_cap, &authority)
}

fn http_req(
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

fn sign_req(
    signer: &Identity,
    auth: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    cat_id: Option<&str>,
) -> Vec<(String, String)> {
    let ts = format_utc_rfc3339_ms(now_utc_ms().unwrap()).unwrap();
    let nonce = format!("n_{:014}", NEXT_ID.fetch_add(1, Ordering::Relaxed));
    let bsha = sha256(body);
    let p = RequestSignParams {
        host_authority: auth,
        method,
        path,
        query,
        body_sha256: &bsha,
        timestamp: &ts,
        nonce: &nonce,
        catalog_id: cat_id,
    };
    let sig = hex_lower(&signer.sign(&request_signing_input(&p).unwrap()));
    vec![
        ("Host".into(), auth.to_owned()),
        ("X-Envs-Signer".into(), signer.fingerprint()),
        ("X-Envs-Timestamp".into(), ts),
        ("X-Envs-Nonce".into(), nonce),
        ("X-Envs-Signature".into(), sig),
        ("Content-Type".into(), "application/json".into()),
    ]
}

fn post_cat_signed(
    addr: SocketAddr,
    signer: &Identity,
    auth: &str,
    ep: &str,
    cat_id: Option<&str>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let hdrs = sign_req(signer, auth, "POST", ep, "", body, cat_id);
    http_req(addr, "POST", ep, &hdrs, body)
}

fn get_cat_signed(
    addr: SocketAddr,
    signer: &Identity,
    auth: &str,
    path: &str,
    cat_id: &str,
) -> (u16, Vec<u8>) {
    let hdrs = sign_req(signer, auth, "GET", path, "", &[], Some(cat_id));
    http_req(addr, "GET", path, &hdrs, &[])
}

fn check_receipt(
    val: &Value,
    pk: &[u8; 32],
    origin: &str,
    cat_id: &str,
    genesis: &[u8; 32],
    prev: Option<&LastSeenReceipt>,
) -> LastSeenReceipt {
    let rec: SignedReceipt = serde_json::from_value(val.clone()).unwrap();
    let genesis_bytes: [u8; 32] = decode_lower_hex_fixed(&rec.genesis_hash).unwrap();
    let head_bytes: [u8; 32] = decode_lower_hex_fixed(&rec.head_hash).unwrap();
    let data = ReceiptData {
        hub_id: &rec.hub_id,
        hub_origin: &rec.hub_origin,
        hub_key_id: &rec.hub_key_id,
        catalog_id: &rec.catalog_id,
        genesis_hash: &genesis_bytes,
        head_seq: rec.head_seq,
        head_hash: &head_bytes,
        issued_at: &rec.issued_at,
    };
    verify_receipt_signature(pk, &data, &rec.signature).unwrap();
    let exp = ReceiptExpectation {
        origin,
        key_id: "hub-k1",
        catalog_id: cat_id,
        genesis_hash: genesis,
        now_ms: now_utc_ms().unwrap(),
        max_age_ms: 300_000,
    };
    verify_receipt_continuity(&data, &exp, prev, Some(&head_bytes)).unwrap()
}

fn append_json(
    rows: &[LogRow],
    sess: &Session,
    seq: u64,
    hash: &[u8; 32],
    blobs: &[envs_core::op::Hash],
) -> Vec<u8> {
    let es: Vec<Value> = rows
        .iter()
        .map(|r| json!({ "entry_b64": B64.encode(&r.entry), "signature": hex_lower(&r.sig) }))
        .collect();
    let bs: Vec<Value> = blobs
        .iter()
        .map(|h| json!({ "sha256": hex_lower(h), "bytes_b64": B64.encode(sess.catalog().blob(h).unwrap().unwrap()) }))
        .collect();
    serde_json::to_vec(&json!({
        "expected_head_seq": seq,
        "expected_head_hash": hex_lower(hash),
        "entries": es,
        "blobs": bs,
    }))
    .unwrap()
}

fn create_json(sess: &Session) -> (String, [u8; 32], Vec<u8>) {
    let id = uuid_str(&sess.state().catalog_id);
    let g = sess.catalog().rows().unwrap().remove(0);
    let gh = entry_hash(&g.entry, &g.sig);
    let b = serde_json::to_vec(&json!({
        "catalog_id": id,
        "entry_b64": B64.encode(&g.entry),
        "signature": hex_lower(&g.sig),
    }))
    .unwrap();
    (id, gh, b)
}

struct World {
    _hdir: ScratchDir,
    _cdir: ScratchDir,
    owner: Identity,
    writer: Identity,
    reader: Identity,
    w_fp: String,
    srv: RunningServer,
    auth: String,
    origin: String,
    pk: [u8; 32],
    sess: Session,
    cat_id: String,
    gen_hash: [u8; 32],
    h5: [u8; 32],
    blob1: [u8; 32],
}

fn boot_at_seq5(tag: &str) -> World {
    let hdir = ScratchDir::new(&format!("h-{tag}"));
    let cdir = ScratchDir::new(&format!("c-{tag}"));
    let owner = Identity::generate().unwrap();
    let writer = Identity::generate().unwrap();
    let reader = Identity::generate().unwrap();
    let mut allowed = BTreeSet::new();
    allowed.insert(owner.fingerprint());
    let (srv, auth, pk) = start_server(hdir.path(), allowed, Some("sec-2"), 64);
    let origin = format!("http://{auth}");
    let trust = TrustStore::new(&cdir.path().join("t")).unwrap();
    let mut sess = Session::create(&cdir.path().join("c.db"), &owner, "o", trust).unwrap();
    let (cat_id, gen_hash, cbody) = create_json(&sess);
    let ch = sign_req(&owner, &auth, "POST", "/v2/catalogs", "", &cbody, None);
    assert_eq!(
        http_req(srv.local_addr(), "POST", "/v2/catalogs", &ch, &cbody).0,
        201
    );

    let w_fp = sess
        .identity_add(
            &owner,
            &writer.x25519_public(),
            &writer.ed25519_public(),
            Role::Writer,
            "w",
        )
        .unwrap();
    let _ = sess
        .identity_add(
            &owner,
            &reader.x25519_public(),
            &reader.ed25519_public(),
            Role::Reader,
            "r",
        )
        .unwrap();
    let _ = sess.set_create(&owner, "prod.api", &[&w_fp]).unwrap();
    let _ = sess
        .version_put(
            &owner,
            "prod.api",
            "API_KEY",
            b"secret-v1",
            &PutOptions::default(),
        )
        .unwrap();
    let rows = sess.catalog().rows().unwrap();
    let blob1: [u8; 32] = sess.state().referenced_blobs().into_iter().next().unwrap();
    let abody = append_json(&rows[1..], &sess, 1, &gen_hash, &[blob1]);
    let ep = format!("/v2/catalogs/{cat_id}/entries");
    let (st, raw) = post_cat_signed(srv.local_addr(), &owner, &auth, &ep, Some(&cat_id), &abody);
    assert_eq!(st, 200);
    let h5: [u8; 32] = decode_lower_hex_fixed(
        serde_json::from_slice::<Value>(&raw).unwrap()["head_hash"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    World {
        _hdir: hdir,
        _cdir: cdir,
        owner,
        writer,
        reader,
        w_fp,
        srv,
        auth,
        origin,
        pk,
        sess,
        cat_id,
        gen_hash,
        h5,
        blob1,
    }
}

#[test]
fn gated_genesis_and_durable_nonce_survives_restart() {
    let hdir = ScratchDir::new("h-gen");
    let cdir = ScratchDir::new("c-gen");
    let leased = Identity::generate().unwrap();
    let (srv, auth, pk) = start_server(hdir.path(), BTreeSet::new(), Some("sec-1"), 32);
    let addr = srv.local_addr();

    let (st, raw) = http_req(
        addr,
        "GET",
        "/v2/health",
        &[("Host".into(), auth.clone())],
        &[],
    );
    assert_eq!(
        (
            st,
            serde_json::from_slice::<Value>(&raw).unwrap()["protocol_version"].as_u64()
        ),
        (200, Some(2))
    );

    let t = TrustStore::new(&cdir.path().join("t")).unwrap();
    let sess = Session::create(&cdir.path().join("l.db"), &leased, "l", t).unwrap();
    let (id, gh, body) = create_json(&sess);
    assert_eq!(
        post_cat_signed(addr, &leased, &auth, "/v2/catalogs", None, &body).0,
        403
    );

    let mut h1 = sign_req(&leased, &auth, "POST", "/v2/catalogs", "", &body, None);
    h1.push(("X-Envs-Internal-Secret".into(), "sec-1".into()));
    let (st, raw) = http_req(addr, "POST", "/v2/catalogs", &h1, &body);
    assert_eq!(st, 201);
    check_receipt(
        &serde_json::from_slice::<Value>(&raw).unwrap()["receipt"],
        &pk,
        &format!("http://{auth}"),
        &id,
        &gh,
        None,
    );
    let (st, raw) = http_req(addr, "POST", "/v2/catalogs", &h1, &body);
    assert_eq!(
        (
            st,
            serde_json::from_slice::<Value>(&raw).unwrap()["error"]["code"].as_str()
        ),
        (401, Some("replayed_nonce"))
    );

    srv.stop();
    let (srv2, _, _) = start_server_at(hdir.path(), BTreeSet::new(), Some("sec-1"), 32, &auth);
    let (st2, raw2) = http_req(srv2.local_addr(), "POST", "/v2/catalogs", &h1, &body);
    assert_eq!(
        (
            st2,
            serde_json::from_slice::<Value>(&raw2).unwrap()["error"]["code"].as_str()
        ),
        (401, Some("replayed_nonce"))
    );
    srv2.stop();
}

#[test]
fn cas_append_blobs_and_role_checks() {
    let mut w = boot_at_seq5("cas");
    let addr = w.srv.local_addr();
    let ep = format!("/v2/catalogs/{}/entries", w.cat_id);
    let rows = w.sess.catalog().rows().unwrap();

    let mut bad_blob = w.sess.catalog().blob(&w.blob1).unwrap().unwrap();
    bad_blob[60] ^= 0xff;
    let bad_b = serde_json::to_vec(&json!({
        "expected_head_seq": 5, "expected_head_hash": hex_lower(&w.h5),
        "entries": [{ "entry_b64": B64.encode(&rows[1].entry), "signature": hex_lower(&rows[1].sig) }],
        "blobs": [{ "sha256": hex_lower(&w.blob1), "bytes_b64": B64.encode(&bad_blob) }],
    })).unwrap();
    assert_eq!(
        post_cat_signed(addr, &w.owner, &w.auth, &ep, Some(&w.cat_id), &bad_b).0,
        400
    );

    let stale = append_json(&rows[1..2], &w.sess, 1, &w.gen_hash, &[]);
    let (st, raw) = post_cat_signed(addr, &w.owner, &w.auth, &ep, Some(&w.cat_id), &stale);
    assert_eq!(
        (
            st,
            serde_json::from_slice::<Value>(&raw).unwrap()["error"]["code"].as_str()
        ),
        (409, Some("head_conflict"))
    );

    w.sess
        .version_put(
            &w.writer,
            "prod.api",
            "API_KEY",
            b"secret-v2",
            &PutOptions::default(),
        )
        .unwrap();
    let r6 = w.sess.catalog().rows().unwrap().pop().unwrap();
    let Op::VersionPut {
        payload_hash: v2h, ..
    } = decode_entry(&r6.entry).unwrap().ops[0]
    else {
        panic!()
    };
    let wb = append_json(&[r6], &w.sess, 5, &w.h5, &[v2h]);
    assert_eq!(
        post_cat_signed(addr, &w.reader, &w.auth, &ep, Some(&w.cat_id), &wb).0,
        403
    );
    let (st, raw) = post_cat_signed(addr, &w.writer, &w.auth, &ep, Some(&w.cat_id), &wb);
    assert_eq!(st, 200);
    check_receipt(
        &serde_json::from_slice::<Value>(&raw).unwrap()["receipt"],
        &w.pk,
        &w.origin,
        &w.cat_id,
        &w.gen_hash,
        None,
    );

    let q_hdr = sign_req(
        &w.reader,
        &w.auth,
        "GET",
        &ep,
        "limit=2&after_seq=4",
        &[],
        Some(&w.cat_id),
    );
    let (st, raw) = http_req(
        addr,
        "GET",
        &format!("{ep}?after_seq=4&limit=2"),
        &q_hdr,
        &[],
    );
    assert_eq!(
        (
            st,
            serde_json::from_slice::<Value>(&raw).unwrap()["entries"]
                .as_array()
                .unwrap()
                .len()
        ),
        (200, 2)
    );
    let bp = format!("/v2/catalogs/{}/blobs/{}", w.cat_id, hex_lower(&v2h));
    let (st, got) = get_cat_signed(addr, &w.reader, &w.auth, &bp, &w.cat_id);
    assert_eq!(
        (st, got),
        (200, w.sess.catalog().blob(&v2h).unwrap().unwrap())
    );
    w.srv.stop();
}

fn assert_refresh_controls(w: &World) {
    let addr = w.srv.local_addr();
    let pause =
        serde_json::to_vec(&json!({ "catalog_id": w.cat_id, "sync_paused": false })).unwrap();
    let sec = ("X-Envs-Internal-Secret".into(), "sec-2".into());
    assert_eq!(
        http_req(
            addr,
            "POST",
            "/v2/entitlements/refresh",
            &[("Host".into(), w.auth.clone()), sec.clone()],
            &pause
        )
        .0,
        401
    );
    let mut reader_h = sign_req(
        &w.reader,
        &w.auth,
        "POST",
        "/v2/entitlements/refresh",
        "",
        &pause,
        None,
    );
    reader_h.push(sec.clone());
    assert_eq!(
        http_req(addr, "POST", "/v2/entitlements/refresh", &reader_h, &pause).0,
        403
    );
    let mut proxy_h = sign_req(
        &w.owner,
        &w.auth,
        "POST",
        "/v2/entitlements/refresh",
        "",
        &pause,
        None,
    );
    proxy_h.extend([
        sec,
        ("X-Envs-Entitlement-Until".into(), String::new()),
        ("X-Envs-Team-Sharing".into(), "false".into()),
        ("X-Envs-Sync-Paused".into(), "true".into()),
    ]);
    let (st, raw) = http_req(addr, "POST", "/v2/entitlements/refresh", &proxy_h, &pause);
    assert_eq!(
        (
            st,
            serde_json::from_slice::<Value>(&raw).unwrap()["sync_paused"].as_bool()
        ),
        (200, Some(true))
    );
}

#[test]
fn destroy_revocation_sync_paused_and_limits() {
    let mut w = boot_at_seq5("pause");
    let addr = w.srv.local_addr();
    let ep = format!("/v2/catalogs/{}/entries", w.cat_id);
    let hp = format!("/v2/catalogs/{}/head", w.cat_id);
    let bp = format!("/v2/catalogs/{}/blobs/{}", w.cat_id, hex_lower(&w.blob1));

    w.sess
        .version_state(&w.owner, "prod.api", "API_KEY", 1, State::Destroyed, None)
        .unwrap();
    let r6 = w.sess.catalog().rows().unwrap().pop().unwrap();
    let h6 = entry_hash(&r6.entry, &r6.sig);
    let db = append_json(&[r6], &w.sess, 5, &w.h5, &[]);
    assert_eq!(
        post_cat_signed(addr, &w.owner, &w.auth, &ep, Some(&w.cat_id), &db).0,
        200
    );
    assert_eq!(
        get_cat_signed(addr, &w.owner, &w.auth, &bp, &w.cat_id).0,
        404
    );

    w.sess
        .identity_role(
            &w.owner,
            &w.w_fp,
            RoleChange::Removed,
            RotateOptions::default(),
        )
        .unwrap();
    let r7 = w.sess.catalog().rows().unwrap().pop().unwrap();
    let rvb = append_json(&[r7], &w.sess, 6, &h6, &[]);
    assert_eq!(
        post_cat_signed(addr, &w.owner, &w.auth, &ep, Some(&w.cat_id), &rvb).0,
        200
    );
    assert_eq!(
        get_cat_signed(addr, &w.writer, &w.auth, &hp, &w.cat_id).0,
        403
    );

    assert_refresh_controls(&w);
    let (st, raw) = post_cat_signed(addr, &w.owner, &w.auth, &ep, Some(&w.cat_id), &rvb);
    assert_eq!(
        (
            st,
            serde_json::from_slice::<Value>(&raw).unwrap()["error"]["code"].as_str()
        ),
        (402, Some("sync_paused"))
    );
    assert_eq!(
        get_cat_signed(addr, &w.owner, &w.auth, &hp, &w.cat_id).0,
        200
    );
    w.srv.stop();
}

#[test]
fn nonce_cache_saturation_and_request_bounds() {
    let hdir = ScratchDir::new("h-ncap");
    let cdir = ScratchDir::new("c-ncap");
    let owner = Identity::generate().unwrap();
    let mut allowed = BTreeSet::new();
    allowed.insert(owner.fingerprint());
    let (srv, auth, _) = start_server(hdir.path(), allowed, None, 2);
    let addr = srv.local_addr();
    let t = TrustStore::new(&cdir.path().join("t")).unwrap();
    let sess = Session::create(&cdir.path().join("c.db"), &owner, "o", t).unwrap();
    let (cat_id, _, cbody) = create_json(&sess);
    assert_eq!(
        post_cat_signed(addr, &owner, &auth, "/v2/catalogs", None, &cbody).0,
        201
    );

    let hp = format!("/v2/catalogs/{cat_id}/head");
    let h2 = sign_req(&owner, &auth, "GET", &hp, "", &[], Some(&cat_id));
    assert_eq!(http_req(addr, "GET", &hp, &h2, &[]).0, 200);
    let (st, raw) = get_cat_signed(addr, &owner, &auth, &hp, &cat_id);
    assert_eq!(
        (
            st,
            serde_json::from_slice::<Value>(&raw).unwrap()["error"]["code"].as_str()
        ),
        (503, Some("nonce_cache_saturated"))
    );
    assert_eq!(http_req(addr, "GET", &hp, &h2, &[]).0, 401);
    assert_eq!(
        http_req(
            addr,
            "GET",
            "/v2/catalogs/../health",
            &[("Host".into(), auth.clone())],
            &[]
        )
        .0,
        400
    );
    assert_eq!(
        http_req(
            addr,
            "POST",
            "/v2/catalogs",
            &[
                ("Host".into(), auth.clone()),
                ("Content-Length".into(), "2".into()),
                ("Content-Length".into(), "2".into()),
            ],
            b"{}",
        )
        .0,
        400
    );
    assert_eq!(
        http_req(
            addr,
            "POST",
            "/v2/catalogs",
            &[("Host".into(), auth)],
            &vec![b'a'; 4 * 1024 * 1024 + 1]
        )
        .0,
        413
    );
    srv.stop();
}

#[test]
fn rejected_genesis_does_not_poison_durable_nonce_store() {
    let hdir = ScratchDir::new("h-nodos");
    let cdir = ScratchDir::new("c-nodos");
    let attacker = Identity::generate().unwrap();
    let owner = Identity::generate().unwrap();
    let mut allowed = BTreeSet::new();
    allowed.insert(owner.fingerprint());
    let (srv, auth, _) = start_server(hdir.path(), allowed, None, 1);
    let addr = srv.local_addr();

    let ta = TrustStore::new(&cdir.path().join("ta")).unwrap();
    let sa = Session::create(&cdir.path().join("a.db"), &attacker, "a", ta).unwrap();
    let (_, _, abody) = create_json(&sa);
    assert_eq!(
        post_cat_signed(addr, &attacker, &auth, "/v2/catalogs", None, &abody).0,
        403
    );

    let to = TrustStore::new(&cdir.path().join("to")).unwrap();
    let so = Session::create(&cdir.path().join("o.db"), &owner, "o", to).unwrap();
    let (_, _, obody) = create_json(&so);
    assert_eq!(
        post_cat_signed(addr, &owner, &auth, "/v2/catalogs", None, &obody).0,
        201
    );
    srv.stop();
}

fn start_server_with_authority(
    data_root: &Path,
    allowed: BTreeSet<String>,
    secret: Option<&str>,
    authority: &str,
) -> RunningServer {
    let mut cfg = make_cfg(data_root, allowed, secret, 64);
    authority.clone_into(&mut cfg.hub_authority);
    cfg.hub_origin = format!("http://{authority}");
    let app = HubApp::open(cfg).unwrap();
    RunningServer::bind_and_serve("127.0.0.1:0", &app).unwrap()
}

#[test]
fn internal_state_snapshot_and_hydrate_round_trip() {
    let (hdir_a, hdir_b) = (ScratchDir::new("h-sync-a"), ScratchDir::new("h-sync-b"));
    let cdir = ScratchDir::new("c-sync");
    let owner = Identity::generate().unwrap();
    let allowed = BTreeSet::from([owner.fingerprint()]);
    let secret = "internal-sync-secret";
    let (srv_a, auth_a, _) = start_server(hdir_a.path(), allowed.clone(), Some(secret), 64);
    let addr_a = srv_a.local_addr();

    let ta = TrustStore::new(&cdir.path().join("ta")).unwrap();
    let mut sa = Session::create(&cdir.path().join("a.db"), &owner, "o", ta).unwrap();
    sa.set_create(&owner, "prod", &[]).unwrap();
    sa.version_put(&owner, "prod", "API_KEY", b"v1", &PutOptions::default())
        .unwrap();
    let rows = sa.catalog().rows().unwrap();
    let blobs = sa.catalog().blob_hashes().unwrap();
    let (cat_id, _, create_body) = create_json(&sa);
    let create_hdrs = sign_req(
        &owner,
        &auth_a,
        "POST",
        "/v2/catalogs",
        "",
        &create_body,
        None,
    );
    let mut create_sec = create_hdrs.clone();
    create_sec.push(("X-Envs-Internal-Secret".into(), secret.into()));
    assert_eq!(
        http_req(addr_a, "POST", "/v2/catalogs", &create_sec, &create_body).0,
        201
    );

    let g_hash = sa.state().hash_at(1).unwrap();
    let delta_body = append_json(&rows[1..], &sa, 1, &g_hash, &blobs);
    let ep = format!("/v2/catalogs/{cat_id}/entries");
    assert_eq!(
        post_cat_signed(addr_a, &owner, &auth_a, &ep, Some(&cat_id), &delta_body).0,
        200
    );

    let state_path = format!("/v2/internal/state/{cat_id}");
    assert_eq!(
        http_req(
            addr_a,
            "GET",
            &state_path,
            &[("Host".into(), auth_a.clone())],
            &[]
        )
        .0,
        401
    );
    let (st, snap_raw) = http_req(
        addr_a,
        "GET",
        &state_path,
        &[
            ("Host".into(), auth_a.clone()),
            ("X-Envs-Internal-Secret".into(), secret.into()),
        ],
        &[],
    );
    assert_eq!(st, 200);
    let snap: Value = serde_json::from_slice(&snap_raw).unwrap();
    assert_eq!(
        (snap["has_catalog"].as_bool(), snap["head_seq"].as_u64()),
        (Some(true), Some(sa.state().head_seq()))
    );
    srv_a.stop();

    verify_hydrated_server(
        hdir_b.path(),
        allowed,
        secret,
        &auth_a,
        &owner,
        &cat_id,
        &snap,
        &sa,
        &create_hdrs,
        &create_body,
    );
}

#[allow(clippy::too_many_arguments)]
fn verify_hydrated_server(
    dir_b: &Path,
    allowed: BTreeSet<String>,
    secret: &str,
    auth: &str,
    owner: &Identity,
    cat_id: &str,
    snap: &Value,
    sa: &Session,
    create_hdrs: &[(String, String)],
    create_body: &[u8],
) {
    let srv_b = start_server_with_authority(dir_b, allowed, Some(secret), auth);
    let addr_b = srv_b.local_addr();
    let state_path = format!("/v2/internal/state/{cat_id}");
    let sec_hdrs = [
        ("Host".into(), auth.to_owned()),
        ("X-Envs-Internal-Secret".into(), secret.to_owned()),
    ];
    let (pre_st, pre_raw) = http_req(addr_b, "GET", &state_path, &sec_hdrs, &[]);
    let pre_snap: Value = serde_json::from_slice(&pre_raw).unwrap();
    assert_eq!(
        (
            pre_st,
            pre_snap["has_catalog"].as_bool(),
            pre_snap["catalog_b64"].is_null(),
            pre_snap["head_seq"].as_u64()
        ),
        (200, Some(false), true, Some(0))
    );
    let pre_hydrate = serde_json::to_vec(&json!({
        "catalog_b64": Value::Null,
        "control_b64": pre_snap["control_b64"],
    }))
    .unwrap();
    let (pre_post_st, pre_post_raw) =
        http_req(addr_b, "POST", &state_path, &sec_hdrs, &pre_hydrate);
    let pre_post_val: Value = serde_json::from_slice(&pre_post_raw).unwrap();
    assert_eq!(
        (pre_post_st, pre_post_val["has_catalog"].as_bool()),
        (200, Some(false))
    );
    let first_bad = serde_json::to_vec(&json!({
        "catalog_b64": B64.encode(b"not-sqlite"),
        "control_b64": pre_snap["control_b64"],
    }))
    .unwrap();
    assert_eq!(
        http_req(addr_b, "POST", &state_path, &sec_hdrs, &first_bad).0,
        400
    );
    assert_eq!(
        get_cat_signed(
            addr_b,
            owner,
            auth,
            &format!("/v2/catalogs/{cat_id}/head"),
            cat_id
        )
        .0,
        404
    );
    let hydrate_body = serde_json::to_vec(&json!({
        "catalog_b64": snap["catalog_b64"],
        "control_b64": snap["control_b64"],
    }))
    .unwrap();
    assert_eq!(
        http_req(addr_b, "POST", &state_path, &sec_hdrs, &hydrate_body).0,
        200
    );

    let (head_st, head_raw) = get_cat_signed(
        addr_b,
        owner,
        auth,
        &format!("/v2/catalogs/{cat_id}/head"),
        cat_id,
    );
    assert_eq!(head_st, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&head_raw).unwrap()["head_seq"].as_u64(),
        Some(sa.state().head_seq())
    );
    let mut replay_hdrs = create_hdrs.to_vec();
    replay_hdrs.push(("X-Envs-Internal-Secret".into(), secret.into()));
    let (rep_st, rep_raw) = http_req(addr_b, "POST", "/v2/catalogs", &replay_hdrs, create_body);
    assert_eq!(
        (
            rep_st,
            serde_json::from_slice::<Value>(&rep_raw).unwrap()["error"]["code"].as_str()
        ),
        (401, Some("replayed_nonce"))
    );

    verify_invalid_hydrates(
        addr_b,
        auth,
        &sec_hdrs,
        &state_path,
        &pre_snap,
        snap,
        sa.state().head_seq(),
        &replay_hdrs,
        create_body,
    );
    srv_b.stop();
}

#[allow(clippy::too_many_arguments)]
fn verify_invalid_hydrates(
    addr_b: SocketAddr,
    auth: &str,
    sec_hdrs: &[(String, String)],
    state_path: &str,
    pre_snap: &Value,
    snap: &Value,
    expected_seq: u64,
    replay_hdrs: &[(String, String)],
    create_body: &[u8],
) {
    let bad_hydrate = serde_json::to_vec(&json!({
        "catalog_b64": B64.encode(b"not-sqlite"),
        "control_b64": pre_snap["control_b64"],
    }))
    .unwrap();
    assert_eq!(
        http_req(addr_b, "POST", state_path, sec_hdrs, &bad_hydrate).0,
        400
    );
    let bad_ctrl_hydrate = serde_json::to_vec(&json!({
        "catalog_b64": snap["catalog_b64"],
        "control_b64": B64.encode(b"not-sqlite"),
    }))
    .unwrap();
    assert_eq!(
        http_req(addr_b, "POST", state_path, sec_hdrs, &bad_ctrl_hydrate).0,
        400
    );
    let mut wal_ctrl = B64
        .decode(pre_snap["control_b64"].as_str().unwrap())
        .unwrap();
    wal_ctrl[18] = 2;
    wal_ctrl[19] = 2;
    let wal_hydrate = serde_json::to_vec(&json!({
        "catalog_b64": snap["catalog_b64"],
        "control_b64": B64.encode(wal_ctrl),
    }))
    .unwrap();
    assert_eq!(
        http_req(addr_b, "POST", state_path, sec_hdrs, &wal_hydrate).0,
        400
    );
    let (preserved_st, preserved_raw) =
        http_req(addr_b, "POST", "/v2/catalogs", replay_hdrs, create_body);
    assert_eq!(
        (
            preserved_st,
            serde_json::from_slice::<Value>(&preserved_raw).unwrap()["error"]["code"].as_str()
        ),
        (401, Some("replayed_nonce"))
    );
    assert_eq!(
        http_req(
            addr_b,
            "POST",
            state_path,
            &[("Host".into(), auth.to_owned())],
            &bad_hydrate
        )
        .0,
        401
    );
    assert_eq!(
        http_req(addr_b, "GET", &format!("{state_path}/extra"), sec_hdrs, &[]).0,
        404
    );
    assert_eq!(
        http_req(
            addr_b,
            "GET",
            "/v2/internal/state/not-a-uuid",
            sec_hdrs,
            &[]
        )
        .0,
        400
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&http_req(addr_b, "GET", state_path, sec_hdrs, &[]).1)
            .unwrap()["head_seq"]
            .as_u64(),
        Some(expected_seq)
    );
}
