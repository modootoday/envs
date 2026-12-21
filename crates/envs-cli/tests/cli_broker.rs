use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use envs_crypto::ctx::ctx;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::hpke_wrap::seal_bytes;
use envs_crypto::identity::verify as verify_ed25519;
use envs_crypto::kdf::sha256;
use envs_server::protocol::{decode_lower_hex_fixed, parse_uuidv7_strict};
use serde_json::{Value, json};

const POLICY_ID: &str = "01950000-0000-7000-8000-0000000000aa";
const CHALLENGE_ID: &str = "01950000-0000-7000-8000-0000000000bb";

fn private_temp_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "envs-cli-broker-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir).expect("create private temp dir");
    dir
}

fn run_envs(
    state_dir: &Path,
    args: &[&str],
    stdin_data: &str,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_envs"));
    cmd.args(args)
        .env("ENVS_STATE_DIR", state_dir)
        .env_remove("ENVS_CATALOG")
        .env_remove("ENVS_IDENTITY")
        .env_remove("ENVS_KEK")
        .env_remove("ENVS_PASSPHRASE")
        .env_remove("ENVS_RECOVERY_CODE")
        .env_remove("ENVS_HUB_BEARER_TOKEN")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn envs binary");
    if !stdin_data.is_empty() {
        child
            .stdin
            .as_mut()
            .expect("piped stdin")
            .write_all(stdin_data.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait envs")
}

#[derive(Clone, Copy)]
enum MockMode {
    Normal,
    BadAudience,
    TamperCapsule,
    UnexpectedKey,
    ExchangeForbidden,
}

struct MockState {
    authority: String,
    catalog_id: String,
    set_id: String,
    mode: MockMode,
    owner_ed25519_pub: [u8; 32],
    owner_fp: String,
    opt_in_enabled: bool,
    recorded_actions: Vec<String>,
    oidc_requests: Vec<String>,
}

fn read_http_request(
    stream: &mut std::net::TcpStream,
) -> (String, String, BTreeMap<String, String>, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).expect("read request");
        assert!(n > 0, "unexpected EOF reading request headers");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).expect("utf8 headers");
    let mut lines = head.split("\r\n");
    let req_line = lines.next().expect("request line");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().expect("method").to_owned();
    let target = parts.next().expect("target").to_owned();
    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_owned();
            if kl == "content-length" {
                content_len = vt.parse::<usize>().expect("content-length");
            }
            headers.insert(kl, vt);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).expect("read body");
        assert!(n > 0, "unexpected EOF reading body");
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    (method, target, headers, body)
}

fn send_json_reply(stream: &mut std::net::TcpStream, status: u16, body: &Value) {
    let bytes = serde_json::to_vec(body).expect("serialize reply");
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Bad Request",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    stream.write_all(&bytes).expect("write body");
}

fn verify_signed_control_plane(
    state: &MockState,
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let signer = headers.get("x-envs-signer").expect("x-envs-signer");
    assert_eq!(signer, &state.owner_fp);
    let ts = headers.get("x-envs-timestamp").expect("x-envs-timestamp");
    let nonce = headers.get("x-envs-nonce").expect("x-envs-nonce");
    let sig_hex = headers.get("x-envs-signature").expect("x-envs-signature");
    let sig: [u8; 64] = decode_lower_hex_fixed(sig_hex).expect("sig hex");
    let cat_raw = parse_uuidv7_strict(&state.catalog_id).expect("cat uuid");
    let sign_in = ctx(
        "broker-v1-req",
        &[
            state.authority.as_bytes(),
            method.as_bytes(),
            path.as_bytes(),
            query.as_bytes(),
            &sha256(body),
            ts.as_bytes(),
            nonce.as_bytes(),
            &cat_raw,
        ],
    );
    assert!(
        verify_ed25519(&state.owner_ed25519_pub, &sign_in, &sig).is_ok(),
        "invalid broker-v1-req signature on {method} {target}"
    );
}

#[allow(clippy::too_many_lines)]
fn handle_mock_connection(mut stream: std::net::TcpStream, shared: &Arc<Mutex<MockState>>) {
    let (method, target, headers, body) = read_http_request(&mut stream);
    let mut st = shared.lock().expect("lock state");

    if target.starts_with("/oidc/token") {
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer mock-gh-req-token")
        );
        st.oidc_requests.push(target.clone());
        send_json_reply(&mut stream, 200, &json!({ "value": "mock-oidc-jwt" }));
        return;
    }

    if target == "/v1/challenges" && method == "POST" {
        let req: Value = serde_json::from_slice(&body).expect("challenge json");
        assert_eq!(req["catalog_id"].as_str(), Some(st.catalog_id.as_str()));
        assert_eq!(req["policy_id"].as_str(), Some(POLICY_ID));
        st.recorded_actions.push("challenge".to_owned());
        let aud = match st.mode {
            MockMode::BadAudience => format!(
                "https://evil.example/v1/exchange/{}/{CHALLENGE_ID}",
                st.catalog_id
            ),
            _ => format!(
                "http://{}/v1/exchange/{}/{CHALLENGE_ID}",
                st.authority, st.catalog_id
            ),
        };
        send_json_reply(
            &mut stream,
            200,
            &json!({
                "challenge_id": CHALLENGE_ID,
                "required_audience": aud,
                "expires_at": "2030-01-01T00:00:30.000Z"
            }),
        );
        return;
    }

    if target == "/v1/exchange" && method == "POST" {
        st.recorded_actions.push("exchange".to_owned());
        if matches!(st.mode, MockMode::ExchangeForbidden) {
            send_json_reply(
                &mut stream,
                403,
                &json!({ "error": "claims_rejected", "message": "caller workflow mismatch" }),
            );
            return;
        }
        let req: Value = serde_json::from_slice(&body).expect("exchange json");
        assert_eq!(req["oidc_jwt"].as_str(), Some("mock-oidc-jwt"));
        assert_eq!(req["challenge_id"].as_str(), Some(CHALLENGE_ID));
        let pk_hex = req["pk_job_x25519_hex"].as_str().expect("pk hex");
        let pk_job: [u8; 32] = decode_lower_hex_fixed(pk_hex).expect("pk 32b");
        let cat_raw = parse_uuidv7_strict(&st.catalog_id).expect("cat");
        let pol_raw = parse_uuidv7_strict(POLICY_ID).expect("pol");
        let ch_raw = parse_uuidv7_strict(CHALLENGE_ID).expect("ch");
        let info = ctx(
            "broker-v1-capsule",
            &[&cat_raw, &pol_raw, &1_u64.to_be_bytes(), &ch_raw, &pk_job],
        );
        let secrets = match st.mode {
            MockMode::UnexpectedKey => json!({ "SYNTH_A": "val_a", "UNEXPECTED_SECRET": "leak" }),
            _ => json!({ "SYNTH_A": "val_a" }),
        };
        let capsule_pt = serde_json::to_vec(&json!({
            "catalog_id": st.catalog_id,
            "policy_id": POLICY_ID,
            "policy_version": 1,
            "set_id": st.set_id,
            "head_seq": 3,
            "head_hash": "00".repeat(32),
            "secrets": secrets,
        }))
        .expect("capsule json");
        let mut sealed = seal_bytes(&pk_job, &info, &capsule_pt).expect("seal");
        if matches!(st.mode, MockMode::TamperCapsule) {
            let last = sealed.len() - 1;
            sealed[last] ^= 0xff;
        }
        send_json_reply(
            &mut stream,
            200,
            &json!({
                "catalog_id": st.catalog_id,
                "policy_id": POLICY_ID,
                "policy_version": 1,
                "set_id": st.set_id,
                "head_seq": 3,
                "head_hash": "00".repeat(32),
                "expires_at": "2030-01-01T00:00:30.000Z",
                "capsule_b64": B64.encode(&sealed),
            }),
        );
        return;
    }

    if target.starts_with(&format!("/v1/catalogs/{}/", st.catalog_id)) {
        verify_signed_control_plane(&st, &method, &target, &headers, &body);
        if target.ends_with("/opt-in") && method == "POST" {
            let req: Value = serde_json::from_slice(&body).expect("opt-in json");
            assert_eq!(req["acknowledge_mode2_trust_boundary"], Value::Bool(true));
            assert!(req["owner_x25519_hex"].as_str().is_some());
            assert!(req["owner_ed25519_hex"].as_str().is_some());
            assert_ne!(req["entries"].as_array().expect("entries").len(), 0);
            st.opt_in_enabled = true;
            st.recorded_actions.push("opt-in-enable".to_owned());
            send_json_reply(&mut stream, 200, &json!({ "opted_in": true }));
            return;
        }
        if target.ends_with("/policies/prepare") && method == "POST" {
            let reader = envs_crypto::identity::Identity::generate().expect("reader id");
            let x_hex = hex_lower(&reader.x25519_public());
            let ed_hex = hex_lower(&reader.ed25519_public());
            st.recorded_actions.push("policy-prepare".to_owned());
            send_json_reply(
                &mut stream,
                200,
                &json!({
                    "policy_id": POLICY_ID,
                    "reader_fingerprint": reader.fingerprint(),
                    "reader_x25519_hex": x_hex,
                    "reader_ed25519_hex": ed_hex,
                }),
            );
            return;
        }
        if target.ends_with(&format!("/policies/{POLICY_ID}")) && method == "PUT" {
            let req: Value = serde_json::from_slice(&body).expect("policy put json");
            assert_eq!(req["expected_policy_version"].as_u64(), Some(0));
            assert_eq!(req["set_name"].as_str(), Some("ci-test"));
            st.recorded_actions.push("policy-put".to_owned());
            send_json_reply(
                &mut stream,
                200,
                &json!({ "policy_id": POLICY_ID, "policy_version": 1 }),
            );
            return;
        }
        if target.ends_with("/policies") && method == "GET" {
            st.recorded_actions.push("policy-list".to_owned());
            send_json_reply(&mut stream, 200, &json!({ "policies": [] }));
            return;
        }
        if target.ends_with("/runs/999111/revoke") && method == "POST" {
            st.recorded_actions.push("run-revoke".to_owned());
            send_json_reply(
                &mut stream,
                200,
                &json!({ "revoked": true, "run_id": "999111" }),
            );
            return;
        }
        if target.contains("/audit") && method == "GET" {
            st.recorded_actions.push("audit".to_owned());
            send_json_reply(&mut stream, 200, &json!({ "events": [] }));
            return;
        }
    }

    send_json_reply(&mut stream, 404, &json!({ "error": "not_found" }));
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_broker_oidc_run_sanitization_fail_closed_and_control_plane() {
    let root = private_temp_dir("e2e");
    let state_dir = root.join("state");
    let id_path = root.join("owner.id");
    let cat_path = root.join("catalog.sqlite");
    let id_str = id_path.to_str().expect("utf8");
    let cat_str = cat_path.to_str().expect("utf8");

    let out = run_envs(&state_dir, &["identity", "new", "--plain", id_str], "", &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let id_file = envs_crypto::identity_file::load(&id_path, false).expect("load owner");
    let owner_key =
        envs_crypto::provider::IdentityKey::new(id_file.open(None).expect("open owner"));
    let owner_fp = owner_key.identity().fingerprint();
    let owner_ed = owner_key.identity().ed25519_public();

    let out = run_envs(
        &state_dir,
        &[
            "init",
            "--catalog",
            cat_str,
            "--identity",
            id_str,
            "--set",
            "ci-test",
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let session = envs_store::Session::open(
        &cat_path,
        envs_store::TrustStore::new(&state_dir.join("trust")).expect("trust"),
        None,
    )
    .expect("open session");
    let cat_bytes = session.state().catalog_id;
    let set_bytes = session.state().set_by_name("ci-test").expect("set").id;
    drop(session);
    let fmt_uuid = |u: &[u8; 16]| -> String {
        let h = hex_lower(u);
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    };
    let catalog_id = fmt_uuid(&cat_bytes);
    let set_id = fmt_uuid(&set_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("local addr");
    let origin = format!("http://{addr}");
    let oidc_url = format!("{origin}/oidc/token");

    let shared = Arc::new(Mutex::new(MockState {
        authority: addr.to_string(),
        catalog_id: catalog_id.clone(),
        set_id,
        mode: MockMode::Normal,
        owner_ed25519_pub: owner_ed,
        owner_fp,
        opt_in_enabled: false,
        recorded_actions: Vec::new(),
        oidc_requests: Vec::new(),
    }));

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let shared_bg = Arc::clone(&shared);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking stream");
                    handle_mock_connection(stream, &shared_bg);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Owner control plane: opt-in enable requires --acknowledge-mode2, then -> policy create -> policy list -> run revoke -> audit
    let fail_no_ack = run_envs(
        &state_dir,
        &[
            "broker",
            "opt-in",
            "enable",
            "--broker",
            &origin,
            "--catalog",
            cat_str,
            "--identity",
            id_str,
        ],
        "",
        &[],
    );
    assert!(!fail_no_ack.status.success());

    let out = run_envs(
        &state_dir,
        &[
            "broker",
            "opt-in",
            "enable",
            "--acknowledge-mode2",
            "--broker",
            &origin,
            "--catalog",
            cat_str,
            "--identity",
            id_str,
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_envs(
        &state_dir,
        &[
            "broker",
            "policy",
            "create",
            "--broker",
            &origin,
            "--catalog",
            cat_str,
            "--identity",
            id_str,
            "--set",
            "ci-test",
            "--repo-id",
            "12345",
            "--owner-id",
            "67890",
            "--job-workflow-ref",
            "modootoday/hub.ws.root/.github/workflows/rp02.yml@refs/heads/main",
            "--workflow-ref",
            "modootoday/hub.ws.root/.github/workflows/rp02.yml@refs/heads/main",
            "--git-ref",
            "refs/heads/main",
            "--key",
            "SYNTH_A",
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_envs(
        &state_dir,
        &[
            "broker",
            "policy",
            "list",
            "--broker",
            &origin,
            "--catalog",
            cat_str,
            "--identity",
            id_str,
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_envs(
        &state_dir,
        &[
            "broker",
            "run",
            "revoke",
            "999111",
            "--attempt",
            "1",
            "--broker",
            &origin,
            "--catalog",
            cat_str,
            "--identity",
            id_str,
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_envs(
        &state_dir,
        &[
            "broker",
            "audit",
            "--limit",
            "10",
            "--broker",
            &origin,
            "--catalog",
            cat_str,
            "--identity",
            id_str,
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Happy path `envs run --oidc github` + env sanitization (A7)
    let env_pair = [
        ("ACTIONS_ID_TOKEN_REQUEST_URL", oidc_url.as_str()),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "mock-gh-req-token"),
        ("ENVS_KEK", "dummy-kek-should-be-stripped"),
        ("ENVS_IDENTITY", id_str),
        ("ENVS_HUB_BEARER_TOKEN", "dummy-hub-token"),
    ];
    #[cfg(unix)]
    let out = run_envs(
        &state_dir,
        &[
            "run",
            "--oidc",
            "github",
            "--broker",
            &origin,
            "--catalog",
            &catalog_id,
            "--policy",
            POLICY_ID,
            "--set",
            "ci-test",
            "--key",
            "SYNTH_A",
            "--",
            "sh",
            "-c",
            "printf 'A=%s|TOK=%s|URL=%s|KEK=%s|ID=%s|HUB=%s\n' \"$SYNTH_A\" \"$ACTIONS_ID_TOKEN_REQUEST_TOKEN\" \"$ACTIONS_ID_TOKEN_REQUEST_URL\" \"$ENVS_KEK\" \"$ENVS_IDENTITY\" \"$ENVS_HUB_BEARER_TOKEN\"",
        ],
        "",
        &env_pair,
    );
    #[cfg(windows)]
    let out = run_envs(
        &state_dir,
        &[
            "run",
            "--oidc",
            "github",
            "--broker",
            &origin,
            "--catalog",
            &catalog_id,
            "--policy",
            POLICY_ID,
            "--set",
            "ci-test",
            "--key",
            "SYNTH_A",
            "--",
            "cmd",
            "/c",
            "echo A=%SYNTH_A%:%ACTIONS_ID_TOKEN_REQUEST_TOKEN%:%ENVS_KEK%:%ENVS_IDENTITY%:%ENVS_HUB_BEARER_TOKEN%",
        ],
        "",
        &env_pair,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    #[cfg(unix)]
    assert_eq!(stdout.trim(), "A=val_a|TOK=|URL=|KEK=|ID=|HUB=");
    #[cfg(windows)]
    {
        assert!(stdout.contains("A=val_a"));
        assert!(!stdout.contains("mock-gh-req-token"));
        assert!(!stdout.contains("dummy-kek-should-be-stripped"));
        assert!(!stdout.contains("dummy-hub-token"));
    }

    // 3. Exit code propagation (non-zero 42)
    #[cfg(unix)]
    let out = run_envs(
        &state_dir,
        &[
            "run",
            "--oidc",
            "github",
            "--broker",
            &origin,
            "--catalog",
            &catalog_id,
            "--policy",
            POLICY_ID,
            "--set",
            "ci-test",
            "--key",
            "SYNTH_A",
            "--",
            "sh",
            "-c",
            "exit 42",
        ],
        "",
        &env_pair,
    );
    #[cfg(windows)]
    let out = run_envs(
        &state_dir,
        &[
            "run",
            "--oidc",
            "github",
            "--broker",
            &origin,
            "--catalog",
            &catalog_id,
            "--policy",
            POLICY_ID,
            "--set",
            "ci-test",
            "--key",
            "SYNTH_A",
            "--",
            "cmd",
            "/c",
            "exit 42",
        ],
        "",
        &env_pair,
    );
    assert_eq!(out.status.code(), Some(42));

    // 4. Fail-closed scenarios (bad audience, tampered HPKE capsule, unexpected key, exchange 403)
    for mode in [
        MockMode::BadAudience,
        MockMode::TamperCapsule,
        MockMode::UnexpectedKey,
        MockMode::ExchangeForbidden,
    ] {
        shared.lock().expect("lock").mode = mode;
        let sentinel = root.join("must-not-exist");
        #[cfg(unix)]
        let (shell_bin, shell_flag, cmd_str) =
            ("sh", "-c", format!("touch {}", sentinel.display()));
        #[cfg(windows)]
        let (shell_bin, shell_flag, cmd_str) = (
            "cmd",
            "/c",
            format!("type nul > \"{}\"", sentinel.display()),
        );
        let out = run_envs(
            &state_dir,
            &[
                "run",
                "--oidc",
                "github",
                "--broker",
                &origin,
                "--catalog",
                &catalog_id,
                "--policy",
                POLICY_ID,
                "--set",
                "ci-test",
                "--key",
                "SYNTH_A",
                "--",
                shell_bin,
                shell_flag,
                &cmd_str,
            ],
            "",
            &env_pair,
        );
        assert!(
            !out.status.success(),
            "fail-closed mode unexpectedly succeeded"
        );
        assert!(
            !sentinel.exists(),
            "child process must not spawn when broker exchange fails"
        );
    }

    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join mock server");
    let st = shared.lock().expect("lock");
    assert!(st.opt_in_enabled);
    assert_ne!(st.oidc_requests.len(), 0);
    let _ = fs::remove_dir_all(&root);
}
