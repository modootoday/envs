use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use envs_crypto::Key32;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::{hkdf32, sha256};
use envs_crypto::random;
use envs_crypto::v5::entry_hash;
use envs_server::error::{format_utc_rfc3339_ms, now_utc_ms};
use envs_server::outbound::{OutboundHttp, OutboundResponse, validate_https_url};
use envs_server::protocol::{
    ReceiptData, RequestSignParams, decode_lower_hex_fixed, receipt_signing_input,
    request_signing_input,
};
use envs_server::{HubApp, RunningServer, ServerConfig, ServerError, SignedReceipt};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("envs-cli-hub-{label}-{}-{id}", std::process::id()));
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Default)]
struct OfflineMockOutbound;

impl OutboundHttp for OfflineMockOutbound {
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
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Vec::new(),
        })
    }

    fn post_json(
        &self,
        url: &str,
        _headers: &[(String, String)],
        _body: &[u8],
        _max_bytes: usize,
        _timeout: Duration,
    ) -> Result<OutboundResponse, ServerError> {
        let _ = validate_https_url(url)?;
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Vec::new(),
        })
    }
}

fn run_envs(state_dir: &Path, args: &[&str], stdin_data: &str) -> Output {
    run_envs_with_env(state_dir, args, stdin_data, None)
}

fn run_envs_with_env(
    state_dir: &Path,
    args: &[&str],
    stdin_data: &str,
    bearer_override: Option<&str>,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_envs"));
    cmd.args(args)
        .env("ENVS_STATE_DIR", state_dir)
        .env_remove("ENVS_CATALOG")
        .env_remove("ENVS_IDENTITY")
        .env_remove("ENVS_KEK")
        .env_remove("ENVS_HUB_BEARER_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(tok) = bearer_override {
        cmd.env("ENVS_HUB_BEARER_TOKEN", tok);
    }
    let mut child = cmd.spawn().expect("spawn envs");
    if !stdin_data.is_empty() {
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(stdin_data.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait envs")
}

fn must_ok(state_dir: &Path, args: &[&str], stdin_data: &str) -> String {
    let out = run_envs(state_dir, args, stdin_data);
    assert!(
        out.status.success(),
        "{args:?} failed ({:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn cli_out(state: &Path, cat: &str, id: &str, extra: &[&str], stdin_data: &str) -> Output {
    let mut args = extra.to_vec();
    args.extend(["--catalog", cat, "--identity", id]);
    run_envs(state, &args, stdin_data)
}

fn cli_ok(state: &Path, cat: &str, id: &str, extra: &[&str], stdin_data: &str) -> String {
    let mut args = extra.to_vec();
    args.extend(["--catalog", cat, "--identity", id]);
    must_ok(state, &args, stdin_data)
}

fn new_identity_with_pubkey(state: &Path, path: &str) -> (String, String, String) {
    must_ok(state, &["identity", "new", "--plain", path], "");
    parse_pubkey(&must_ok(state, &["identity", "pubkey", path], ""))
}

fn parse_pubkey(out: &str) -> (String, String, String) {
    let mut fp = None;
    let mut x = None;
    let mut e = None;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("fingerprint ") {
            fp = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("x25519 ") {
            x = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("ed25519 ") {
            e = Some(v.to_owned());
        }
    }
    (fp.expect("fp"), x.expect("x25519"), e.expect("ed25519"))
}

fn make_cfg(
    data_root: &Path,
    authority: &str,
    allowed: BTreeSet<String>,
    secret: Option<&str>,
) -> ServerConfig {
    let seed: [u8; 32] = random::bytes().expect("seed");
    ServerConfig {
        bind_addr: authority.to_owned(),
        data_root: data_root.to_path_buf(),
        hub_id: "hub-cli-test".into(),
        hub_origin: format!("http://{authority}"),
        hub_authority: authority.to_owned(),
        hub_key_id: "hub-k1".into(),
        hub_ed25519_seed: Key32::from_bytes(seed),
        previous_key: None,
        max_request_bytes: 4 * 1024 * 1024,
        allowed_genesis_signers: allowed,
        internal_refresh_secret: secret.map(|s| Zeroizing::new(s.to_owned())),
        nonce_cache_capacity: 4096,
        worker_threads: 4,
        clock_skew_secs: 60,
    }
}

fn spawn_hub(
    data_root: &Path,
    allowed: BTreeSet<String>,
    secret: Option<&str>,
) -> (RunningServer, String) {
    let probe = RunningServer::bind_and_serve(
        "127.0.0.1:0",
        &HubApp::open_with_outbound(
            make_cfg(data_root, "127.0.0.1:0", allowed.clone(), secret),
            &(Arc::new(OfflineMockOutbound) as Arc<dyn OutboundHttp>),
            Duration::from_millis(50),
        )
        .expect("probe hub"),
    )
    .expect("probe bind");
    let auth = format!("127.0.0.1:{}", probe.local_addr().port());
    probe.stop();

    let app = HubApp::open_with_outbound(
        make_cfg(data_root, &auth, allowed, secret),
        &(Arc::new(OfflineMockOutbound) as Arc<dyn OutboundHttp>),
        Duration::from_millis(50),
    )
    .expect("open hub");
    let srv = RunningServer::bind_and_serve(&auth, &app).expect("bind hub");
    (srv, format!("http://{auth}"))
}

#[test]
fn cli_hub_two_device_sync_and_control_plane() {
    let root = ScratchDir::new("sync");
    let (state_a, state_b) = (root.path().join("state-a"), root.path().join("state-b"));
    let (id_a, id_b) = (root.path().join("a.id"), root.path().join("b.id"));
    let (cat_a, cat_b) = (root.path().join("a.sqlite"), root.path().join("b.sqlite"));
    let snap = root.path().join("genesis.snap");
    let (a_s, a_i) = (cat_a.to_str().unwrap(), id_a.to_str().unwrap());
    let (b_s, b_i) = (cat_b.to_str().unwrap(), id_b.to_str().unwrap());
    let snap_s = snap.to_str().unwrap();

    let (fp_a, _, _) = new_identity_with_pubkey(&state_a, a_i);
    let (_, x_b, e_b) = new_identity_with_pubkey(&state_b, b_i);

    cli_ok(&state_a, a_s, a_i, &["init"], "");
    must_ok(&state_a, &["backup", "--to", snap_s, "--catalog", a_s], "");
    cli_ok(&state_a, a_s, a_i, &["set", "API_KEY"], "from-a\n");
    cli_ok(
        &state_a,
        a_s,
        a_i,
        &[
            "grant",
            "--x25519",
            &x_b,
            "--ed25519",
            &e_b,
            "--role",
            "writer",
            "--set",
            "default",
        ],
        "",
    );

    let (srv, url) = spawn_hub(&root.path().join("hub-data"), BTreeSet::from([fp_a]), None);
    assert!(
        cli_ok(&state_a, a_s, a_i, &["hub", "link", &url, "--register"], "")
            .contains("linked catalog")
    );
    assert!(cli_ok(&state_a, a_s, a_i, &["hub", "push"], "").contains("pushed "));
    assert!(cli_ok(&state_a, a_s, a_i, &["hub", "status"], "").contains("sync_state: in-sync"));

    must_ok(&state_b, &["restore", snap_s, "--to", b_s, "--trust"], "");
    cli_ok(&state_b, b_s, b_i, &["hub", "link", &url], "");
    assert!(cli_ok(&state_b, b_s, b_i, &["hub", "pull"], "").contains("pulled "));
    assert_eq!(
        cli_ok(&state_b, b_s, b_i, &["get", "API_KEY", "--raw"], ""),
        "from-a"
    );

    cli_ok(&state_b, b_s, b_i, &["set", "WORKER_KEY"], "from-b\n");
    cli_ok(&state_b, b_s, b_i, &["hub", "push"], "");
    cli_ok(&state_a, a_s, a_i, &["hub", "pull"], "");
    assert_eq!(
        cli_ok(&state_a, a_s, a_i, &["get", "WORKER_KEY", "--raw"], ""),
        "from-b"
    );

    verify_owner_schedule_and_oidc(&state_a, a_s, a_i);
    verify_owner_webhooks_and_audit(&state_a, a_s, a_i);
    srv.stop();
}

fn verify_owner_schedule_and_oidc(state: &Path, cat: &str, id: &str) {
    let sched = cli_ok(
        state,
        cat,
        id,
        &[
            "hub",
            "schedule",
            "set",
            "default",
            "--interval",
            "30",
            "--warn",
            "7",
        ],
        "",
    );
    assert!(sched.contains("interval_days=30 warn_days=7"));

    let oidc_args = [
        "hub",
        "oidc",
        "add",
        "--provider",
        "github_actions",
        "--issuer",
        "https://token.actions.githubusercontent.com",
        "--claim",
        "repository_id=123",
        "--claim",
        "repository_owner_id=456",
        "--claim",
        "job_workflow_ref=modootoday/envs/.github/workflows/ci.yml@refs/heads/main",
        "--set-scope",
        "default",
    ];
    let oidc_out = cli_ok(state, cat, id, &oidc_args, "");
    let binding_id = oidc_out
        .trim()
        .strip_prefix("oidc binding created: ")
        .expect("binding_id");
    assert!(cli_ok(state, cat, id, &["hub", "oidc", "list"], "").contains(binding_id));
    cli_ok(state, cat, id, &["hub", "oidc", "rm", binding_id], "");
    assert!(!cli_ok(state, cat, id, &["hub", "oidc", "list"], "").contains(binding_id));
}

fn verify_owner_webhooks_and_audit(state: &Path, cat: &str, id: &str) {
    let wh_args = [
        "hub",
        "webhook",
        "add",
        "--url",
        "https://hooks.example.com/envs",
        "--event",
        "entry.appended",
    ];
    let wh_out = cli_ok(state, cat, id, &wh_args, "");
    let mut lines = wh_out.lines();
    let webhook_id = lines
        .next()
        .and_then(|l| l.strip_prefix("webhook created: "))
        .expect("webhook_id");
    let secret = lines
        .next()
        .and_then(|l| l.strip_prefix("secret (shown once): "))
        .expect("secret");
    assert_ne!(secret, "");
    let wh_list = cli_ok(state, cat, id, &["hub", "webhook", "list"], "");
    assert!(wh_list.contains(webhook_id) && !wh_list.contains(secret));
    cli_ok(state, cat, id, &["hub", "webhook", "rm", webhook_id], "");

    let audit = cli_ok(state, cat, id, &["hub", "audit"], "");
    assert!(audit.contains("catalog.create") && audit.contains("schedule.put"));
    assert!(audit.contains("oidc_binding.create") && audit.contains("webhook.create"));
}

fn post_internal_refresh(
    addr: SocketAddr,
    authority: &str,
    owner_key_path: &Path,
    internal_secret: &str,
    catalog_id: &str,
    sync_paused: bool,
) {
    let id = envs_crypto::identity_file::load(owner_key_path, true)
        .expect("load owner key")
        .open(None)
        .expect("open owner key");
    let body = serde_json::to_vec(&json!({
        "catalog_id": catalog_id,
        "team_sharing": true,
        "sync_paused": sync_paused,
    }))
    .unwrap();
    let now_ms = now_utc_ms().unwrap();
    let ts = format_utc_rfc3339_ms(now_ms).unwrap();
    let nonce_raw: [u8; 16] = random::bytes().unwrap();
    let nonce = hex_lower(&nonce_raw);
    let bsha = sha256(&body);
    let sign_in = request_signing_input(&RequestSignParams {
        host_authority: authority,
        method: "POST",
        path: "/v2/entitlements/refresh",
        query: "",
        body_sha256: &bsha,
        timestamp: &ts,
        nonce: &nonce,
        catalog_id: None,
    })
    .unwrap();
    let sig = hex_lower(&id.sign(&sign_in));
    let req = format!(
        "POST /v2/entitlements/refresh HTTP/1.1\r\nHost: {authority}\r\n\
         Content-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\
         X-Envs-Internal-Secret: {internal_secret}\r\n\
         X-Envs-Signer: {}\r\nX-Envs-Timestamp: {ts}\r\nX-Envs-Nonce: {nonce}\r\nX-Envs-Signature: {sig}\r\n\r\n",
        body.len(),
        id.fingerprint()
    );
    let mut stream = TcpStream::connect(addr).expect("connect internal refresh");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "refresh failed: {resp}");
}

fn create_test_oidc_and_webhook(state: &Path, cat: &str, id: &str) -> (String, String) {
    let oidc_args = [
        "hub",
        "oidc",
        "add",
        "--provider",
        "github_actions",
        "--issuer",
        "https://token.actions.githubusercontent.com",
        "--claim",
        "repository_id=1",
        "--claim",
        "repository_owner_id=2",
        "--claim",
        "job_workflow_ref=modootoday/envs/.github/workflows/ci.yml@refs/heads/main",
        "--set-scope",
        "default",
    ];
    let binding_out = cli_ok(state, cat, id, &oidc_args, "");
    let binding_id = binding_out
        .trim()
        .strip_prefix("oidc binding created: ")
        .unwrap()
        .to_owned();
    let wh_args = [
        "hub",
        "webhook",
        "add",
        "--url",
        "https://hooks.example.com/e",
        "--event",
        "entry.appended",
    ];
    let wh_out = cli_ok(state, cat, id, &wh_args, "");
    let webhook_id = wh_out
        .lines()
        .next()
        .unwrap()
        .strip_prefix("webhook created: ")
        .unwrap()
        .to_owned();
    (binding_id, webhook_id)
}

#[test]
fn cli_hub_sync_paused_carve_out() {
    let root = ScratchDir::new("paused");
    let (state, id_path, cat_path) = (
        root.path().join("state"),
        root.path().join("owner.id"),
        root.path().join("cat.sqlite"),
    );
    let (cat_s, id_s) = (cat_path.to_str().unwrap(), id_path.to_str().unwrap());

    let (fp, _, _) = new_identity_with_pubkey(&state, id_s);
    cli_ok(&state, cat_s, id_s, &["init"], "");
    let secret = "internal-test-secret";
    let (srv, url) = spawn_hub(
        &root.path().join("hub-data"),
        BTreeSet::from([fp]),
        Some(secret),
    );
    cli_ok(
        &state,
        cat_s,
        id_s,
        &["hub", "link", &url, "--register"],
        "",
    );
    let (binding_id, webhook_id) = create_test_oidc_and_webhook(&state, cat_s, id_s);

    let status_out = cli_ok(&state, cat_s, id_s, &["hub", "status"], "");
    let cat_id = status_out
        .lines()
        .find_map(|l| l.strip_prefix("catalog_id: "))
        .unwrap()
        .to_owned();
    let authority = format!("127.0.0.1:{}", srv.local_addr().port());
    post_internal_refresh(
        srv.local_addr(),
        &authority,
        &id_path,
        secret,
        &cat_id,
        true,
    );

    cli_ok(&state, cat_s, id_s, &["set", "AFTER_PAUSE"], "v1\n");
    let push_res = cli_out(&state, cat_s, id_s, &["hub", "push"], "");
    assert!(!push_res.status.success(), "push must fail when paused");
    assert!(String::from_utf8_lossy(&push_res.stderr).contains("sync_paused"));

    assert!(cli_ok(&state, cat_s, id_s, &["hub", "status"], "").contains("sync_paused: true"));
    cli_ok(&state, cat_s, id_s, &["hub", "pull"], "");
    cli_ok(&state, cat_s, id_s, &["hub", "oidc", "rm", &binding_id], "");
    cli_ok(
        &state,
        cat_s,
        id_s,
        &["hub", "webhook", "rm", &webhook_id],
        "",
    );
    srv.stop();
}

#[derive(Clone)]
enum MockMode {
    Normal {
        head_seq: u64,
        head_hash: [u8; 32],
    },
    SignedWithRogue {
        head_seq: u64,
        head_hash: [u8; 32],
    },
    Fixed {
        key_id: String,
        head_seq: u64,
        head_hash: [u8; 32],
    },
}

struct MockServerState {
    origin: String,
    active_key_id: String,
    active_id: Identity,
    rogue_id: Identity,
    catalog_id: String,
    genesis_hash: [u8; 32],
    mode: MockMode,
}

fn spawn_adversarial_hub() -> (
    Arc<Mutex<MockServerState>>,
    Arc<AtomicBool>,
    JoinHandle<()>,
    String,
) {
    let seed: [u8; 32] = random::bytes().expect("seed");
    let active_id = Identity::from_secrets(hkdf32(&seed, b"x"), &Key32::from_bytes(seed)).unwrap();
    let rogue_id = Identity::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let st = Arc::new(Mutex::new(MockServerState {
        origin: origin.clone(),
        active_key_id: "hub-k1".into(),
        active_id,
        rogue_id,
        catalog_id: String::new(),
        genesis_hash: seed,
        mode: MockMode::Normal {
            head_seq: 1,
            head_hash: seed,
        },
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let (st_c, stop_c) = (Arc::clone(&st), Arc::clone(&stop));
    let handle = thread::spawn(move || mock_loop(&listener, &st_c, &stop_c));
    (st, stop, handle, origin)
}

fn mock_loop(listener: &TcpListener, st: &Arc<Mutex<MockServerState>>, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut conn, _)) => handle_mock_conn(&mut conn, st),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn handle_mock_conn(conn: &mut TcpStream, st: &Arc<Mutex<MockServerState>>) {
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let Ok(n) = conn.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head_str = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let cl: usize = head_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while raw.len() < head_end + cl {
        let Ok(n) = conn.read(&mut buf) else { return };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let target = head_str
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("/");
    let path = target.split('?').next().unwrap_or(target);
    let (status, json_body) = build_mock_reply(path, &raw[head_end..head_end + cl], st);
    let resp_bytes = serde_json::to_vec(&json_body).unwrap();
    let hdr = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_bytes.len()
    );
    let _ = conn.write_all(hdr.as_bytes());
    let _ = conn.write_all(&resp_bytes);
}

fn sign_mock_receipt(
    st: &MockServerState,
    key_id: &str,
    signer: &Identity,
    head_seq: u64,
    head_hash: &[u8; 32],
) -> SignedReceipt {
    let ts = format_utc_rfc3339_ms(now_utc_ms().unwrap()).unwrap();
    let gen_hex = hex_lower(&st.genesis_hash);
    let h_hex = hex_lower(head_hash);
    let data = ReceiptData {
        hub_id: "hub-adv",
        hub_origin: &st.origin,
        hub_key_id: key_id,
        catalog_id: &st.catalog_id,
        genesis_hash: &st.genesis_hash,
        head_seq,
        head_hash,
        issued_at: &ts,
    };
    let msg = receipt_signing_input(&data).unwrap();
    SignedReceipt {
        hub_id: "hub-adv".into(),
        hub_origin: st.origin.clone(),
        hub_key_id: key_id.to_owned(),
        catalog_id: st.catalog_id.clone(),
        genesis_hash: gen_hex,
        head_seq,
        head_hash: h_hex,
        issued_at: ts,
        signature: hex_lower(&signer.sign(&msg)),
    }
}

fn build_mock_reply(path: &str, body: &[u8], st: &Arc<Mutex<MockServerState>>) -> (u16, Value) {
    let mut s = st.lock().unwrap();
    if path == "/v2/health" {
        return (
            200,
            json!({
                "hub_id": "hub-adv", "hub_origin": s.origin, "protocol_version": 2, "status": "ok",
                "hub_keys": [{ "key_id": s.active_key_id, "ed25519_pubkey": hex_lower(&s.active_id.ed25519_public()) }]
            }),
        );
    }
    if path == "/v2/catalogs" {
        let req: Value = serde_json::from_slice(body).unwrap();
        let entry = B64.decode(req["entry_b64"].as_str().unwrap()).unwrap();
        let sig: [u8; 64] = decode_lower_hex_fixed(req["signature"].as_str().unwrap()).unwrap();
        let gh = entry_hash(&entry, &sig);
        req["catalog_id"]
            .as_str()
            .unwrap()
            .clone_into(&mut s.catalog_id);
        s.genesis_hash = gh;
        s.mode = MockMode::Normal {
            head_seq: 1,
            head_hash: gh,
        };
        let rcpt = sign_mock_receipt(&s, &s.active_key_id, &s.active_id, 1, &gh);
        return (
            201,
            json!({ "catalog_id": s.catalog_id, "genesis_hash": hex_lower(&gh), "head_seq": 1, "head_hash": hex_lower(&gh), "receipt": rcpt }),
        );
    }
    let (rcpt, seq, hash_hex) = match s.mode.clone() {
        MockMode::Normal {
            head_seq,
            head_hash,
        } => (
            sign_mock_receipt(&s, &s.active_key_id, &s.active_id, head_seq, &head_hash),
            head_seq,
            hex_lower(&head_hash),
        ),
        MockMode::SignedWithRogue {
            head_seq,
            head_hash,
        } => (
            sign_mock_receipt(&s, "hub-rogue", &s.rogue_id, head_seq, &head_hash),
            head_seq,
            hex_lower(&head_hash),
        ),
        MockMode::Fixed {
            key_id,
            head_seq,
            head_hash,
        } => (
            sign_mock_receipt(&s, &key_id, &s.active_id, head_seq, &head_hash),
            head_seq,
            hex_lower(&head_hash),
        ),
    };
    if path.ends_with("/head") {
        return (
            200,
            json!({ "catalog_id": s.catalog_id, "genesis_hash": hex_lower(&s.genesis_hash), "head_seq": seq, "head_hash": hash_hex, "receipt": rcpt }),
        );
    }
    if path.ends_with("/entries") {
        return (200, json!({ "entries": [], "receipt": rcpt }));
    }
    (
        200,
        json!({ "head_seq": seq, "set_count": 1, "member_count": 1, "schedules": [] }),
    )
}

#[test]
fn cli_hub_rejects_rollback_equivocation_wrong_key_and_plaintext_http() {
    let root = ScratchDir::new("security");
    let (state, id_p, cat_p) = (
        root.path().join("state"),
        root.path().join("o.id"),
        root.path().join("c.sqlite"),
    );
    let (cat_s, id_s) = (cat_p.to_str().unwrap(), id_p.to_str().unwrap());
    must_ok(&state, &["identity", "new", "--plain", id_s], "");
    cli_ok(&state, cat_s, id_s, &["init"], "");

    let http_fail = cli_out(
        &state,
        cat_s,
        id_s,
        &["hub", "link", "http://hub.example.com"],
        "",
    );
    assert!(
        !http_fail.status.success()
            && String::from_utf8_lossy(&http_fail.stderr).contains("loopback")
    );

    let (st, stop, handle, url) = spawn_adversarial_hub();
    cli_ok(
        &state,
        cat_s,
        id_s,
        &["hub", "link", &url, "--register"],
        "",
    );
    cli_ok(&state, cat_s, id_s, &["set", "K1"], "v1\n");

    let fake_hash: [u8; 32] = random::bytes().unwrap();
    let local_cat = envs_store::Catalog::open(&cat_p).unwrap();
    let rows = local_cat.rows().unwrap();
    let cat_state = envs_store::replay(local_cat.catalog_id(), &rows).unwrap();
    let local_seq = cat_state.head_seq();
    let hash_at_1 = cat_state.hash_at(1).unwrap();
    let hash_at_local = cat_state.head_hash();
    drop(local_cat);

    st.lock().unwrap().mode = MockMode::SignedWithRogue {
        head_seq: local_seq,
        head_hash: hash_at_local,
    };
    let r1 = cli_out(&state, cat_s, id_s, &["hub", "status"], "");
    assert!(
        !r1.status.success() && String::from_utf8_lossy(&r1.stderr).contains("unpinned hub_key_id")
    );

    st.lock().unwrap().mode = MockMode::Fixed {
        key_id: "hub-k1".into(),
        head_seq: local_seq,
        head_hash: fake_hash,
    };
    let r2 = cli_out(&state, cat_s, id_s, &["hub", "status"], "");
    assert!(!r2.status.success() && String::from_utf8_lossy(&r2.stderr).contains("equivocation"));

    st.lock().unwrap().mode = MockMode::Normal {
        head_seq: local_seq,
        head_hash: hash_at_local,
    };
    cli_ok(&state, cat_s, id_s, &["hub", "status"], "");

    st.lock().unwrap().mode = MockMode::Fixed {
        key_id: "hub-k1".into(),
        head_seq: 1,
        head_hash: hash_at_1,
    };
    let r3 = cli_out(&state, cat_s, id_s, &["hub", "status"], "");
    assert!(!r3.status.success() && String::from_utf8_lossy(&r3.stderr).contains("rolled back"));

    st.lock().unwrap().mode = MockMode::Fixed {
        key_id: "hub-k1".into(),
        head_seq: local_seq,
        head_hash: fake_hash,
    };
    let r4 = cli_out(&state, cat_s, id_s, &["hub", "status"], "");
    assert!(!r4.status.success() && String::from_utf8_lossy(&r4.stderr).contains("equivocation"));

    st.lock().unwrap().mode = MockMode::Fixed {
        key_id: "hub-k1".into(),
        head_seq: local_seq + 1,
        head_hash: fake_hash,
    };
    let r5 = cli_out(&state, cat_s, id_s, &["hub", "pull"], "");
    let r5_err = String::from_utf8_lossy(&r5.stderr);
    assert!(
        !r5.status.success(),
        "r5 unexpectedly succeeded: {}",
        String::from_utf8_lossy(&r5.stdout)
    );
    assert!(
        r5_err.contains("withheld"),
        "unexpected r5 stderr: {r5_err}"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

fn read_mock_http_req(conn: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let n = conn.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head_str = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let cl: usize = head_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while raw.len() < head_end + cl {
        let Ok(n) = conn.read(&mut buf) else { break };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let path = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    let body = raw[head_end..raw.len().min(head_end + cl)].to_vec();
    Some((head_str, path, body))
}

fn write_mock_json_resp(conn: &mut TcpStream, status: u16, val: &Value) {
    let payload = serde_json::to_vec(val).unwrap();
    let hdr = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = conn.write_all(hdr.as_bytes());
    let _ = conn.write_all(&payload);
}

fn spawn_mock_oauth_server(
    access_tok: &'static str,
    refresh_tok: &'static str,
) -> (String, Arc<AtomicBool>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let origin_c = origin.clone();
    let token_calls = Arc::new(AtomicU64::new(0));
    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let Some((_, path, _)) = read_mock_http_req(&mut conn) else {
                        continue;
                    };
                    let (st, val) = match path.as_str() {
                        "/.well-known/oauth-authorization-server" => (
                            200,
                            json!({
                                "issuer": origin_c,
                                "device_authorization_endpoint": format!("{origin_c}/oauth/device"),
                                "token_endpoint": format!("{origin_c}/oauth/token")
                            }),
                        ),
                        "/oauth/device" => (
                            200,
                            json!({
                                "device_code": "cli-dev-code",
                                "user_code": "CLI-1234",
                                "verification_uri": format!("{origin_c}/activate"),
                                "expires_in": 120,
                                "interval": 1
                            }),
                        ),
                        "/oauth/token" => {
                            if token_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                                (400, json!({ "error": "authorization_pending" }))
                            } else {
                                (
                                    200,
                                    json!({
                                        "access_token": access_tok,
                                        "refresh_token": refresh_tok,
                                        "expires_in": 3600,
                                        "token_type": "Bearer"
                                    }),
                                )
                            }
                        }
                        _ => (404, json!({})),
                    };
                    write_mock_json_resp(&mut conn, st, &val);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (origin, stop, handle)
}

type SeenAuthLog = Arc<Mutex<Vec<(String, Option<String>, bool)>>>;

fn spawn_mock_bearer_hub_server() -> (String, SeenAuthLog, Arc<AtomicBool>, JoinHandle<()>) {
    let seed: [u8; 32] = random::bytes().unwrap();
    let hub_id_key = Identity::from_secrets(hkdf32(&seed, b"x"), &Key32::from_bytes(seed)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let origin_c = origin.clone();
    let seen_auth: SeenAuthLog = Arc::new(Mutex::new(Vec::new()));
    let seen_auth_c = Arc::clone(&seen_auth);

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let Some((head_str, path, body_bytes)) = read_mock_http_req(&mut conn) else {
                        continue;
                    };
                    let auth_hdr = head_str.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_owned())
                    });
                    let has_sig = head_str
                        .lines()
                        .any(|l| l.to_ascii_lowercase().starts_with("x-envs-signature:"));
                    seen_auth_c
                        .lock()
                        .unwrap()
                        .push((path.clone(), auth_hdr, has_sig));

                    let (st, val) =
                        build_bearer_hub_reply(&path, &body_bytes, &origin_c, &hub_id_key);
                    write_mock_json_resp(&mut conn, st, &val);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (origin, seen_auth, stop, handle)
}

fn build_bearer_hub_reply(
    path: &str,
    body_bytes: &[u8],
    hub_origin: &str,
    hub_id_key: &Identity,
) -> (u16, Value) {
    match path {
        "/v2/health" => (
            200,
            json!({
                "hub_id": "hub-oauth-test",
                "hub_origin": hub_origin,
                "protocol_version": 2,
                "status": "ok",
                "hub_keys": [{
                    "key_id": "hub-k1",
                    "ed25519_pubkey": hex_lower(&hub_id_key.ed25519_public())
                }]
            }),
        ),
        "/v2/catalogs" => {
            let req: Value = serde_json::from_slice(body_bytes).unwrap();
            let entry = B64.decode(req["entry_b64"].as_str().unwrap()).unwrap();
            let sig: [u8; 64] = decode_lower_hex_fixed(req["signature"].as_str().unwrap()).unwrap();
            let gh = entry_hash(&entry, &sig);
            let cid = req["catalog_id"].as_str().unwrap().to_owned();
            let ts = format_utc_rfc3339_ms(now_utc_ms().unwrap()).unwrap();
            let gen_hex = hex_lower(&gh);
            let rdata = ReceiptData {
                hub_id: "hub-oauth-test",
                hub_origin,
                hub_key_id: "hub-k1",
                catalog_id: &cid,
                genesis_hash: &gh,
                head_seq: 1,
                head_hash: &gh,
                issued_at: &ts,
            };
            let rmsg = receipt_signing_input(&rdata).unwrap();
            let rcpt = SignedReceipt {
                hub_id: "hub-oauth-test".into(),
                hub_origin: hub_origin.to_owned(),
                hub_key_id: "hub-k1".into(),
                catalog_id: cid.clone(),
                genesis_hash: gen_hex.clone(),
                head_seq: 1,
                head_hash: gen_hex.clone(),
                issued_at: ts,
                signature: hex_lower(&hub_id_key.sign(&rmsg)),
            };
            (
                201,
                json!({
                    "catalog_id": cid,
                    "genesis_hash": gen_hex,
                    "head_seq": 1,
                    "head_hash": gen_hex,
                    "receipt": rcpt
                }),
            )
        }
        "/v2/entitlements/refresh" => {
            let req: Value = serde_json::from_slice(body_bytes).unwrap();
            let cid = req["catalog_id"].as_str().unwrap();
            (
                200,
                json!({
                    "ok": true,
                    "catalog_id": cid,
                    "sync_paused": false
                }),
            )
        }
        _ => (
            404,
            json!({ "error": { "code": "not_found", "message": "not found" } }),
        ),
    }
}

#[test]
fn cli_hub_oauth_device_flow_link_and_refresh() {
    let root = ScratchDir::new("oauth");
    let (state, id_p, cat_p) = (
        root.path().join("state"),
        root.path().join("o.id"),
        root.path().join("c.sqlite"),
    );
    let (cat_s, id_s) = (cat_p.to_str().unwrap(), id_p.to_str().unwrap());
    must_ok(&state, &["identity", "new", "--plain", id_s], "");
    cli_ok(&state, cat_s, id_s, &["init"], "");

    let oauth_access_tok = "oauth_access_tok_0123456789abcdef0123";
    let oauth_refresh_tok = "oauth_refresh_tok_0123456789abcdef012";
    let (oauth_origin, oauth_stop, oauth_handle) =
        spawn_mock_oauth_server(oauth_access_tok, oauth_refresh_tok);
    let (hub_origin, seen_auth, hub_stop, hub_handle) = spawn_mock_bearer_hub_server();

    // 1. Login via RFC 8628 device flow
    let login_out = run_envs(
        &state,
        &[
            "hub",
            "auth",
            "login",
            &hub_origin,
            "--issuer",
            &oauth_origin,
            "--client-id",
            "cli-test",
            "--resource",
            &hub_origin,
        ],
        "",
    );
    assert!(
        login_out.status.success(),
        "auth login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let login_err = String::from_utf8_lossy(&login_out.stderr);
    assert!(login_err.contains("CLI-1234"));
    assert!(login_err.contains("/activate"));
    let login_stdout = String::from_utf8_lossy(&login_out.stdout);
    assert!(!login_stdout.contains(oauth_access_tok));

    // 2. Status never discloses tokens
    let status_out = must_ok(&state, &["hub", "auth", "status", &hub_origin], "");
    assert!(status_out.contains(&format!("hub_origin: {hub_origin}")));
    assert!(status_out.contains(&format!("issuer: {oauth_origin}")));
    assert!(status_out.contains("status: active"));
    assert!(!status_out.contains(oauth_access_tok));
    assert!(!status_out.contains(oauth_refresh_tok));

    // 3. `envs hub link --register` attaches Authorization: Bearer
    cli_ok(
        &state,
        cat_s,
        id_s,
        &["hub", "link", &hub_origin, "--register"],
        "",
    );

    // 4. `envs hub refresh` attaches Authorization: Bearer + signature and prints status
    let refresh_out = cli_ok(&state, cat_s, id_s, &["hub", "refresh"], "");
    assert!(refresh_out.contains("catalog_id: "));
    assert!(refresh_out.contains("sync_paused: false"));
    assert!(!refresh_out.contains("entitled_until"));

    // 5. Logout removes stored token; refresh without token fails with instructions
    must_ok(&state, &["hub", "auth", "logout", &hub_origin], "");
    let unauth_refresh = cli_out(&state, cat_s, id_s, &["hub", "refresh"], "");
    assert!(!unauth_refresh.status.success());
    let unauth_err = String::from_utf8_lossy(&unauth_refresh.stderr);
    assert!(unauth_err.contains("envs hub auth login"));
    assert!(unauth_err.contains("ENVS_HUB_BEARER_TOKEN"));

    // 6. ENVS_HUB_BEARER_TOKEN override works for `envs hub refresh`
    let env_tok = "env_bearer_override_0123456789abcdef01";
    let env_refresh = run_envs_with_env(
        &state,
        &["hub", "refresh", "--catalog", cat_s, "--identity", id_s],
        "",
        Some(env_tok),
    );
    assert!(
        env_refresh.status.success(),
        "env override refresh failed: {}",
        String::from_utf8_lossy(&env_refresh.stderr)
    );

    let recorded = seen_auth.lock().unwrap().clone();
    assert!(recorded.iter().any(|(p, auth, sig)| {
        p == "/v2/catalogs"
            && auth.as_deref() == Some(&format!("Bearer {oauth_access_tok}"))
            && *sig
    }));
    assert!(recorded.iter().any(|(p, auth, sig)| {
        p == "/v2/entitlements/refresh"
            && auth.as_deref() == Some(&format!("Bearer {oauth_access_tok}"))
            && *sig
    }));
    assert!(recorded.iter().any(|(p, auth, sig)| {
        p == "/v2/entitlements/refresh"
            && auth.as_deref() == Some(&format!("Bearer {env_tok}"))
            && *sig
    }));

    oauth_stop.store(true, Ordering::Relaxed);
    hub_stop.store(true, Ordering::Relaxed);
    let _ = oauth_handle.join();
    let _ = hub_handle.join();
}
