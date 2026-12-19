use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dryoc::classic::crypto_box::{crypto_box_keypair, crypto_box_seal_open};
use dryoc::constants::CRYPTO_BOX_SEALBYTES;
use envs_ingest::Dialect;
use envs_lua::{
    BuiltinConnector, DnsResolver, HostContext, HttpPolicy, HttpTransport, HttpWireResponse,
    LocalDiffKind, LocalExportPlan, LuaValue, PreparedHttpRequest, Sandbox, SandboxError,
    ScriptDigest, ScriptSource, SecretEntry, SecretStore, apply_local_export,
    extract_pushed_metadata, extract_wrangler_vars, extract_wrangler_vars_from_str,
};
use envs_store::{CatalogEntryRef, DriftKind, PushLedger, PushLedgerEntry};

const FAKE_ALPHA: &str = "FAKE_CONNECTOR_VAL_ALPHA_111";
const FAKE_BETA: &str = "FAKE_CONNECTOR_VAL_BETA_222";
const FAKE_CF_TOKEN: &str = "FAKE_CF_BEARER_TOKEN_333";
const FAKE_GH_TOKEN: &str = "FAKE_GH_PAT_TOKEN_444";

fn temp_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "envs-conn-test-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[derive(Debug)]
struct FixedDns {
    addr: SocketAddr,
}

impl FixedDns {
    fn new(ip: [u8; 4]) -> Arc<Self> {
        Arc::new(Self {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), 443),
        })
    }
}

impl DnsResolver for FixedDns {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, SandboxError> {
        Ok(vec![self.addr])
    }
}

#[derive(Debug, Clone)]
struct CapturedHttp {
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct QueueTransport {
    responses: Mutex<VecDeque<HttpWireResponse>>,
    captured: Mutex<Vec<CapturedHttp>>,
}

impl QueueTransport {
    fn with_responses(resps: Vec<HttpWireResponse>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(resps)),
            captured: Mutex::new(Vec::new()),
        })
    }

    fn captured(&self) -> Vec<CapturedHttp> {
        self.captured.lock().expect("lock").clone()
    }
}

impl HttpTransport for QueueTransport {
    fn send(
        &self,
        request: &PreparedHttpRequest,
        _resolved_addrs: &[SocketAddr],
        _policy: &HttpPolicy,
    ) -> Result<HttpWireResponse, SandboxError> {
        let headers = request
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
            .collect();
        self.captured.lock().expect("lock").push(CapturedHttp {
            method: request.method.clone(),
            url: request.url.clone(),
            headers,
            body: request.body.as_deref().map_or_else(Vec::new, Clone::clone),
        });
        let next = self
            .responses
            .lock()
            .expect("lock")
            .pop_front()
            .ok_or_else(|| SandboxError::HttpTransport("mock queue exhausted".to_owned()))?;
        Ok(next)
    }
}

fn json_ok_resp(body: &str) -> HttpWireResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    HttpWireResponse {
        status: 200,
        headers,
        body: body.as_bytes().to_vec(),
    }
}

#[test]
fn builtin_connectors_match_pinned_digests_and_freeze_params() {
    for connector in BuiltinConnector::ALL {
        let source = connector.source();
        assert_eq!(
            ScriptDigest::compute(source.bytes),
            connector.digest(),
            "pinned digest must match embedded connector source"
        );
        assert_eq!(BuiltinConnector::by_name(connector.name()), Some(connector));
    }
    assert_eq!(BuiltinConnector::Local.allowed_hosts(), &[] as &[&str]);
    assert_eq!(
        BuiltinConnector::CloudflareWorkers.allowed_hosts(),
        &["api.cloudflare.com"]
    );
    assert_eq!(
        BuiltinConnector::GithubActions.allowed_hosts(),
        &["api.github.com"]
    );

    let mut nested = BTreeMap::new();
    nested.insert("env".to_owned(), LuaValue::String("prod".to_owned()));
    nested.insert("region".to_owned(), LuaValue::String("us".to_owned()));

    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let ctx = HostContext::new()
        .with_param("tag", LuaValue::String("a/b c".to_owned()))
        .with_param("nested", LuaValue::Map(nested))
        .with_param(
            "items",
            LuaValue::Array(vec![LuaValue::String("VAR_1".to_owned())]),
        );

    let res = sandbox
        .eval_with_host(
            &ScriptSource::trust_local(
                "params-encode-check",
                br#"
                local ok = pcall(function() host.params.tag = "mut" end)
                local ok_arr = pcall(function() host.params.items[1] = "X" end)
                local ok_map = pcall(function() host.params.nested.env = "dev" end)
                assert(not ok, "host.params must be read-only")
                assert(not ok_arr, "nested host.params array must be read-only")
                assert(not ok_map, "nested host.params map must be read-only")
                local top_count = 0
                for _ in pairs(host.params) do top_count = top_count + 1 end
                local nested_count = 0
                for _ in pairs(host.params.nested) do nested_count = nested_count + 1 end
                local _, state_tbl = pairs(host.params)
                local ok_state = pcall(function() state_tbl.evil = 1 end)
                assert(not ok_state, "pairs state table must remain frozen")
                local exact_max = host.url_encode(string.rep("a", 4096))
                assert(#exact_max == 4096)
                local ok_over = pcall(function() host.url_encode(string.rep("a", 4097)) end)
                assert(not ok_over, "4097-byte url_encode must fail")
                return {
                    encoded = host.url_encode(host.params.tag),
                    len = #host.params.items,
                    first = host.params.items[1],
                    top_count = top_count,
                    nested_count = nested_count,
                }
                "#,
            ),
            &ctx,
        )
        .expect("params and url_encode succeed");

    let LuaValue::Map(m) = res.value else {
        panic!("expected map");
    };
    assert_eq!(
        m.get("encoded"),
        Some(&LuaValue::String("a%2Fb%20c".to_owned()))
    );
    assert_eq!(m.get("len"), Some(&LuaValue::Integer(1)));
    assert_eq!(m.get("first"), Some(&LuaValue::String("VAR_1".to_owned())));
    assert_eq!(m.get("top_count"), Some(&LuaValue::Integer(3)));
    assert_eq!(m.get("nested_count"), Some(&LuaValue::Integer(2)));
}

#[test]
fn local_connector_preserves_formatting_supports_dry_run_and_blocks_escapes() {
    let root = temp_dir("local-export");
    let initial = b"# app config\r\nSINGLE='keep-me'\r\nAPI_KEY=\"stale\"\r\n";
    let env_file = root.join(".env");
    fs::write(&env_file, initial).expect("write initial .env");

    let mut store = SecretStore::new();
    store
        .insert(
            SecretEntry::new("SINGLE", 1, "hmac:s1", b"keep-me".to_vec()).expect("single entry"),
        )
        .expect("insert single");
    store
        .insert(
            SecretEntry::new("API_KEY", 2, "hmac:a2", FAKE_ALPHA.as_bytes().to_vec())
                .expect("api entry"),
        )
        .expect("insert api");
    store
        .insert(
            SecretEntry::new("NEW_KEY", 1, "hmac:n1", FAKE_BETA.as_bytes().to_vec())
                .expect("new entry"),
        )
        .expect("insert new");

    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let dry_ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_param("format", LuaValue::String("dotenv".to_owned()))
        .with_param("dry_run", LuaValue::Bool(true));

    let dry_out = sandbox
        .eval_with_host(&BuiltinConnector::Local.source(), &dry_ctx)
        .expect("local.luau dry-run eval");
    let dry_plan = LocalExportPlan::from_lua_value(&dry_out.value).expect("valid dry plan");
    assert!(dry_plan.dry_run);
    assert_eq!(dry_plan.dialect, Dialect::Dotenv16);
    assert_eq!(dry_plan.target_path, ".env");

    let dry_report = apply_local_export(&root, &dry_plan, &store).expect("dry-run apply");
    assert!(dry_report.changed);
    assert_ne!(dry_report.before_digest, dry_report.after_digest);
    // Dry-run must leave .env untouched on disk.
    assert_eq!(fs::read(&env_file).expect("read .env"), initial);

    // Apply for real and confirm formatting preservation + secret updates.
    let write_ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_param("format", LuaValue::String("dotenv".to_owned()))
        .with_param("dry_run", LuaValue::Bool(false));
    let write_out = sandbox
        .eval_with_host(&BuiltinConnector::Local.source(), &write_ctx)
        .expect("local.luau write eval");
    let write_plan = LocalExportPlan::from_lua_value(&write_out.value).expect("valid write plan");
    let write_report = apply_local_export(&root, &write_plan, &store).expect("apply write");
    assert!(write_report.changed);
    assert_eq!(write_report.after_digest, dry_report.after_digest);
    assert_eq!(write_report.diffs.len(), 3);
    assert_eq!(write_report.diffs[0].kind, LocalDiffKind::Updated);
    assert_eq!(write_report.diffs[1].kind, LocalDiffKind::Added);
    assert_eq!(write_report.diffs[2].kind, LocalDiffKind::Unchanged);

    let on_disk = fs::read_to_string(&env_file).expect("read updated .env");
    assert!(on_disk.starts_with("# app config\r\nSINGLE='keep-me'\r\n"));
    assert!(on_disk.contains("\r\n"));
    assert!(on_disk.contains(FAKE_ALPHA));
    assert!(on_disk.contains(FAKE_BETA));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn local_connector_routes_all_formats_and_blocks_traversal() {
    let root = temp_dir("local-formats");
    let mut store = SecretStore::new();
    store
        .insert(
            SecretEntry::new("APP_KEY", 1, "hmac:k1", FAKE_ALPHA.as_bytes().to_vec())
                .expect("app entry"),
        )
        .expect("insert");
    let sandbox = Sandbox::with_defaults().expect("sandbox");

    // Verify all other formats route to the expected dialects & paths.
    for (fmt_name, scope, extra_target, want_path, want_dialect) in [
        (
            "env-d",
            "production",
            None,
            ".env.d/production",
            Dialect::Envs0,
        ),
        (
            "dev-vars",
            "staging",
            None,
            ".dev.vars.staging",
            Dialect::Dotenv16,
        ),
        ("compose", "default", None, ".env", Dialect::Compose),
        (
            "systemd",
            "default",
            Some("deploy/app.env"),
            "deploy/app.env",
            Dialect::Systemd,
        ),
    ] {
        let mut ctx = HostContext::new()
            .with_secrets(store.clone())
            .with_param("format", LuaValue::String(fmt_name.to_owned()))
            .with_param("scope", LuaValue::String(scope.to_owned()));
        if let Some(tp) = extra_target {
            ctx = ctx.with_param("target_path", LuaValue::String(tp.to_owned()));
        }
        let res = sandbox
            .eval_with_host(&BuiltinConnector::Local.source(), &ctx)
            .expect("format plan succeeds");
        let plan = LocalExportPlan::from_lua_value(&res.value).expect("valid plan");
        assert_eq!(plan.target_path, want_path);
        assert_eq!(plan.dialect, want_dialect);
    }

    // Path traversal must be rejected before touching disk.
    let bad_ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_param("format", LuaValue::String("dotenv".to_owned()))
        .with_param("target_path", LuaValue::String("../escape.env".to_owned()));
    let bad_res = sandbox
        .eval_with_host(&BuiltinConnector::Local.source(), &bad_ctx)
        .expect("plan generated");
    assert!(matches!(
        LocalExportPlan::from_lua_value(&bad_res.value),
        Err(SandboxError::LayoutError(_))
    ));

    #[cfg(unix)]
    {
        let outside = temp_dir("outside-symlink");
        let outside_target = outside.join("target.env");
        fs::write(&outside_target, b"").expect("write outside");
        std::os::unix::fs::symlink(&outside_target, root.join("link.env")).expect("symlink");
        let sym_ctx = HostContext::new()
            .with_secrets(store.clone())
            .with_param("format", LuaValue::String("dotenv".to_owned()))
            .with_param("target_path", LuaValue::String("link.env".to_owned()));
        let sym_out = sandbox
            .eval_with_host(&BuiltinConnector::Local.source(), &sym_ctx)
            .expect("sym plan");
        let sym_plan = LocalExportPlan::from_lua_value(&sym_out.value).expect("valid plan syntax");
        let err = apply_local_export(&root, &sym_plan, &store)
            .expect_err("symlink target must be refused");
        assert!(matches!(err, SandboxError::LayoutError(_)));
        let _ = fs::remove_dir_all(&outside);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wrangler_parser_reads_toml_and_jsonc_var_keys_and_blocks_symlink_escape() {
    let toml_text = r#"
name = "worker-app"
[vars]
PUBLIC_URL = "https://example.com"
PLAIN_FLAG = "true"
[env.production.vars]
STAGE_KEY = "prod"
[env.staging.vars]
IGNORED_ENV_KEY = "staging"
"#;
    let toml_info = extract_wrangler_vars_from_str("wrangler.toml", toml_text, Some("production"))
        .expect("toml parses");
    assert_eq!(toml_info.source_file.as_deref(), Some("wrangler.toml"));
    assert_eq!(
        toml_info.var_keys.into_iter().collect::<Vec<_>>(),
        vec!["PLAIN_FLAG", "PUBLIC_URL", "STAGE_KEY"]
    );

    let jsonc_text = r#"{
        // Single line comment containing // "fake": "ignored"
        "name": "worker-jsonc",
        /* Block comment */
        "vars": {
            "COMMENT_URL": "https://a.invalid//path",
            "JSONC_VAR": "1",
        },
        "env": {
            "staging": {
                "vars": {
                    "STAGING_ONLY": "yes",
                },
            },
        },
    }"#;
    let jsonc_info = extract_wrangler_vars_from_str("wrangler.jsonc", jsonc_text, Some("staging"))
        .expect("jsonc parses");
    assert_eq!(jsonc_info.source_file.as_deref(), Some("wrangler.jsonc"));
    assert_eq!(
        jsonc_info.var_keys.into_iter().collect::<Vec<_>>(),
        vec!["COMMENT_URL", "JSONC_VAR", "STAGING_ONLY"]
    );

    let root = temp_dir("wrangler-fs");
    fs::write(root.join("wrangler.toml"), toml_text).expect("write wrangler.toml");
    let fs_info = extract_wrangler_vars(&root, Some("production")).expect("extract from dir");
    assert!(fs_info.var_keys.contains("PUBLIC_URL"));
    assert!(fs_info.var_keys.contains("STAGE_KEY"));

    #[cfg(unix)]
    {
        let outside = temp_dir("wrangler-outside");
        let ext_file = outside.join("wrangler.toml");
        fs::write(&ext_file, toml_text).expect("write outside");
        let escape_dir = temp_dir("wrangler-escape");
        std::os::unix::fs::symlink(&ext_file, escape_dir.join("wrangler.toml")).expect("symlink");
        let err = extract_wrangler_vars(&escape_dir, None).expect_err("escaping symlink must fail");
        assert!(matches!(err, SandboxError::LayoutError(_)));
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&escape_dir);
    }

    let _ = fs::remove_dir_all(&root);
}

fn cf_test_store() -> SecretStore {
    let mut store = SecretStore::new();
    store
        .insert(
            SecretEntry::new(
                "CLOUDFLARE_API_TOKEN",
                1,
                "hmac:tok",
                FAKE_CF_TOKEN.as_bytes().to_vec(),
            )
            .expect("tok"),
        )
        .expect("insert tok");
    store
        .insert(
            SecretEntry::new("APP_SECRET", 4, "hmac:app4", FAKE_ALPHA.as_bytes().to_vec())
                .expect("app"),
        )
        .expect("insert app");
    store
}

#[test]
fn cloudflare_workers_connector_rejects_var_collision_and_pushes_bulk() {
    let store = cf_test_store();

    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let policy = BuiltinConnector::CloudflareWorkers
        .default_http_policy()
        .expect("policy");
    let dns = FixedDns::new([104, 16, 132, 229]);

    // 1) Var/secret name collision refuses BEFORE any HTTP call.
    let collision_transport = QueueTransport::with_responses(vec![]);
    let collision_ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_http_policy(policy.clone())
        .with_dns_resolver(dns.clone())
        .with_http_transport(collision_transport.clone())
        .with_param("account_id", LuaValue::String("acct/1".to_owned()))
        .with_param("script_name", LuaValue::String("my app".to_owned()))
        .with_param(
            "wrangler_vars",
            LuaValue::Array(vec![LuaValue::String("APP_SECRET".to_owned())]),
        );

    let err = sandbox
        .eval_with_host(
            &BuiltinConnector::CloudflareWorkers.source(),
            &collision_ctx,
        )
        .expect_err("collision must refuse");
    assert!(matches!(err, SandboxError::Runtime(_)));
    assert!(collision_transport.captured().is_empty());

    // 2) Bulk mode push without collision sends PUT .../secrets.
    let bulk_transport =
        QueueTransport::with_responses(vec![json_ok_resp(r#"{"success":true,"result":{}}"#)]);
    let bulk_ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_http_policy(policy.clone())
        .with_dns_resolver(dns.clone())
        .with_http_transport(bulk_transport.clone())
        .with_param("account_id", LuaValue::String("acct/1".to_owned()))
        .with_param("script_name", LuaValue::String("my app".to_owned()))
        .with_param("mode", LuaValue::String("bulk".to_owned()))
        .with_param(
            "wrangler_vars",
            LuaValue::Array(vec![LuaValue::String("PUBLIC_VAR".to_owned())]),
        );

    let bulk_res = sandbox
        .eval_with_host(&BuiltinConnector::CloudflareWorkers.source(), &bulk_ctx)
        .expect("bulk push succeeds");
    let bulk_summary =
        extract_pushed_metadata(&bulk_res.value).expect("extract bulk connector summary");
    assert_eq!(bulk_summary.connector, "cloudflare-workers");
    assert_eq!(bulk_summary.scope, "bulk");
    assert_eq!(bulk_summary.secrets_required, vec!["APP_SECRET"]);
    assert_eq!(bulk_summary.pushed.len(), 1);
    assert_eq!(bulk_summary.pushed[0].name, "APP_SECRET");
    assert_eq!(bulk_summary.pushed[0].version, 4);

    let captured_bulk = bulk_transport.captured();
    assert_eq!(captured_bulk.len(), 1);
    assert_eq!(captured_bulk[0].method, "PUT");
    assert_eq!(
        captured_bulk[0].url,
        "https://api.cloudflare.com/client/v4/accounts/acct%2F1/workers/scripts/my%20app/secrets"
    );
    assert_eq!(
        captured_bulk[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some(format!("Bearer {FAKE_CF_TOKEN}").as_str())
    );
    let body_json: serde_json::Value =
        serde_json::from_slice(&captured_bulk[0].body).expect("valid JSON");
    assert_eq!(body_json["name"], "APP_SECRET");
    assert_eq!(body_json["text"], FAKE_ALPHA);
    assert_eq!(body_json["type"], "secret_text");
}

#[test]
fn cloudflare_workers_connector_pushes_versioned_bindings() {
    let mut store = cf_test_store();
    store
        .insert(
            SecretEntry::new(
                "SECOND_SECRET",
                9,
                "hmac:sec9",
                FAKE_BETA.as_bytes().to_vec(),
            )
            .expect("second"),
        )
        .expect("insert second");
    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let policy = BuiltinConnector::CloudflareWorkers
        .default_http_policy()
        .expect("policy");
    let dns = FixedDns::new([104, 16, 132, 229]);
    let ver_transport =
        QueueTransport::with_responses(vec![json_ok_resp(r#"{"success":true,"result":{}}"#)]);
    let ver_ctx = HostContext::new()
        .with_secrets(store)
        .with_http_policy(policy)
        .with_dns_resolver(dns)
        .with_http_transport(ver_transport.clone())
        .with_param("account_id", LuaValue::String("acct-1".to_owned()))
        .with_param("script_name", LuaValue::String("worker".to_owned()))
        .with_param("mode", LuaValue::String("versioned".to_owned()));

    let ver_res = sandbox
        .eval_with_host(&BuiltinConnector::CloudflareWorkers.source(), &ver_ctx)
        .expect("versioned push succeeds");
    let ver_summary = extract_pushed_metadata(&ver_res.value).expect("extract versioned summary");
    assert_eq!(ver_summary.scope, "versioned");
    assert_eq!(ver_summary.pushed.len(), 2);

    let captured_ver = ver_transport.captured();
    assert_eq!(captured_ver.len(), 1);
    assert_eq!(captured_ver[0].method, "POST");
    assert_eq!(
        captured_ver[0].url,
        "https://api.cloudflare.com/client/v4/accounts/acct-1/workers/scripts/worker/versions"
    );
    let ver_json: serde_json::Value =
        serde_json::from_slice(&captured_ver[0].body).expect("valid JSON");
    let bindings = ver_json["bindings"].as_array().expect("bindings array");
    assert_eq!(bindings.len(), 2);
    assert_eq!(bindings[0]["name"], "APP_SECRET");
    assert_eq!(bindings[0]["text"], FAKE_ALPHA);
    assert_eq!(bindings[1]["name"], "SECOND_SECRET");
    assert_eq!(bindings[1]["text"], FAKE_BETA);
}

fn gh_test_store() -> SecretStore {
    let mut store = SecretStore::new();
    store
        .insert(
            SecretEntry::new(
                "GITHUB_TOKEN",
                1,
                "hmac:gh",
                FAKE_GH_TOKEN.as_bytes().to_vec(),
            )
            .expect("gh tok"),
        )
        .expect("insert gh tok");
    store
        .insert(
            SecretEntry::new("DEPLOY_KEY", 2, "hmac:dk2", FAKE_ALPHA.as_bytes().to_vec())
                .expect("dk"),
        )
        .expect("insert dk");
    store
        .insert(
            SecretEntry::new("WEBHOOK_SIG", 5, "hmac:wh5", FAKE_BETA.as_bytes().to_vec())
                .expect("wh"),
        )
        .expect("insert wh");
    store
}

#[test]
fn github_actions_connector_seals_environment_and_org_secrets() {
    let (public_key, secret_key) = crypto_box_keypair();
    let gh_pk_b64 = STANDARD.encode(public_key);
    let pk_json = format!(r#"{{"key_id":"key-42","key":"{gh_pk_b64}"}}"#);
    let store = gh_test_store();

    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let policy = BuiltinConnector::GithubActions
        .default_http_policy()
        .expect("policy");
    let dns = FixedDns::new([140, 82, 114, 6]);

    let env_transport = QueueTransport::with_responses(vec![
        json_ok_resp(&pk_json),
        json_ok_resp("{}"),
        json_ok_resp("{}"),
    ]);
    let env_ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_http_policy(policy.clone())
        .with_dns_resolver(dns.clone())
        .with_http_transport(env_transport.clone())
        .with_param("scope", LuaValue::String("environment".to_owned()))
        .with_param("owner", LuaValue::String("modootoday".to_owned()))
        .with_param("repo", LuaValue::String("envs".to_owned()))
        .with_param("environment", LuaValue::String("prod/us east".to_owned()));

    let outcome = sandbox
        .eval_with_host(&BuiltinConnector::GithubActions.source(), &env_ctx)
        .expect("github-actions env push succeeds");
    let summary = extract_pushed_metadata(&outcome.value).expect("extract summary");
    assert_eq!(summary.connector, "github-actions");
    assert_eq!(summary.scope, "environment");
    assert_eq!(summary.pushed.len(), 2);

    let reqs = env_transport.captured();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(
        reqs[0].url,
        "https://api.github.com/repos/modootoday/envs/environments/prod%2Fus%20east/secrets/public-key"
    );

    // Unseal each PUT encrypted_value with GitHub's secret key to verify exact plaintext round-trip.
    let expected_values = [("DEPLOY_KEY", FAKE_ALPHA), ("WEBHOOK_SIG", FAKE_BETA)];
    for (idx, (secret_name, expected_pt)) in expected_values.iter().enumerate() {
        let req = &reqs[idx + 1];
        assert_eq!(req.method, "PUT");
        assert_eq!(
            req.url,
            format!(
                "https://api.github.com/repos/modootoday/envs/environments/prod%2Fus%20east/secrets/{secret_name}"
            )
        );
        let payload: serde_json::Value = serde_json::from_slice(&req.body).expect("valid PUT JSON");
        assert_eq!(payload["key_id"], "key-42");
        let enc_b64 = payload["encrypted_value"]
            .as_str()
            .expect("encrypted_value string");
        let enc_bytes = STANDARD.decode(enc_b64).expect("valid b64 ciphertext");
        let mut unsealed = vec![0u8; enc_bytes.len() - CRYPTO_BOX_SEALBYTES];
        crypto_box_seal_open(&mut unsealed, &enc_bytes, &public_key, &secret_key)
            .expect("recipient unseals GitHub Actions secret");
        assert_eq!(unsealed, expected_pt.as_bytes());
    }

    // Also verify organization scope includes `visibility` on PUT requests.
    let org_transport = QueueTransport::with_responses(vec![
        json_ok_resp(&pk_json),
        json_ok_resp("{}"),
        json_ok_resp("{}"),
    ]);
    let org_ctx = HostContext::new()
        .with_secrets(store)
        .with_http_policy(policy)
        .with_dns_resolver(dns)
        .with_http_transport(org_transport.clone())
        .with_param("scope", LuaValue::String("organization".to_owned()))
        .with_param("owner", LuaValue::String("modootoday".to_owned()))
        .with_param("visibility", LuaValue::String("selected".to_owned()));
    sandbox
        .eval_with_host(&BuiltinConnector::GithubActions.source(), &org_ctx)
        .expect("github-actions org push succeeds");
    let org_reqs = org_transport.captured();
    assert_eq!(
        org_reqs[0].url,
        "https://api.github.com/orgs/modootoday/actions/secrets/public-key"
    );
    let org_put: serde_json::Value = serde_json::from_slice(&org_reqs[1].body).expect("org PUT");
    assert_eq!(org_put["visibility"], "selected");
}

#[test]
fn connector_push_summary_drives_push_ledger_and_drift_report() {
    let store = gh_test_store();

    let (public_key, _) = crypto_box_keypair();
    let pk_json = format!(
        r#"{{"key_id":"k1","key":"{}"}}"#,
        STANDARD.encode(public_key)
    );
    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let ctx = HostContext::new()
        .with_secrets(store)
        .with_http_policy(
            BuiltinConnector::GithubActions
                .default_http_policy()
                .expect("policy"),
        )
        .with_dns_resolver(FixedDns::new([140, 82, 114, 6]))
        .with_http_transport(QueueTransport::with_responses(vec![
            json_ok_resp(&pk_json),
            json_ok_resp("{}"),
            json_ok_resp("{}"),
        ]))
        .with_param("owner", LuaValue::String("modootoday".to_owned()))
        .with_param("repo", LuaValue::String("envs".to_owned()));
    let outcome = sandbox
        .eval_with_host(&BuiltinConnector::GithubActions.source(), &ctx)
        .expect("repo push succeeds");
    let summary = extract_pushed_metadata(&outcome.value).expect("summary");

    // Record the pushed metadata into envs-store::PushLedger and verify full DriftReport cycle.
    let mut ledger = PushLedger::open_in_memory().expect("ledger init");
    let connector_digest = outcome.digest.to_prefixed_hex();
    let ledger_rows: Vec<PushLedgerEntry> = summary
        .pushed
        .iter()
        .map(|item| PushLedgerEntry {
            target_id: summary.target_id.clone(),
            connector_name: summary.connector.clone(),
            connector_digest: connector_digest.clone(),
            scope: summary.scope.clone(),
            secret_name: item.name.clone(),
            version_id: item.version,
            keyed_digest: item.digest.clone(),
            pushed_at: "2026-12-19T12:40:00.000Z".to_owned(),
        })
        .collect();
    ledger.record_push(&ledger_rows).expect("record push rows");

    let in_sync_catalog = vec![
        CatalogEntryRef {
            secret_name: "DEPLOY_KEY".to_owned(),
            version_id: 2,
            keyed_digest: "hmac:dk2".to_owned(),
        },
        CatalogEntryRef {
            secret_name: "WEBHOOK_SIG".to_owned(),
            version_id: 5,
            keyed_digest: "hmac:wh5".to_owned(),
        },
    ];
    let sync_report = ledger
        .drift(&summary.target_id, &summary.scope, &in_sync_catalog)
        .expect("in-sync drift");
    assert!(!sync_report.has_drift());
    assert_eq!(sync_report.in_sync_count(), 2);

    // Mutate catalog: stale DEPLOY_KEY, missing ADDED_KEY, extra WEBHOOK_SIG.
    let drifted_catalog = vec![
        CatalogEntryRef {
            secret_name: "DEPLOY_KEY".to_owned(),
            version_id: 3,
            keyed_digest: "hmac:dk3".to_owned(),
        },
        CatalogEntryRef {
            secret_name: "ADDED_KEY".to_owned(),
            version_id: 1,
            keyed_digest: "hmac:add1".to_owned(),
        },
    ];
    let drift_report = ledger
        .drift(&summary.target_id, &summary.scope, &drifted_catalog)
        .expect("drifted report");
    assert!(drift_report.has_drift());
    assert_eq!(drift_report.stale_count(), 1);
    assert_eq!(drift_report.missing_count(), 1);
    assert_eq!(drift_report.extra_count(), 1);
    assert_eq!(drift_report.entries[0].kind, DriftKind::Missing);
    assert_eq!(drift_report.entries[1].kind, DriftKind::Stale);
    assert_eq!(drift_report.entries[2].kind, DriftKind::Extra);
}

#[test]
fn local_export_enforces_private_modes_blocks_symlink_dirs_and_verifies_plan_metadata() {
    let root = temp_dir("local-hardening");
    let mut store = SecretStore::new();
    store
        .insert(SecretEntry::new("APP_KEY", 2, "hmac:k2", FAKE_ALPHA.as_bytes().to_vec()).unwrap())
        .unwrap();
    let sandbox = Sandbox::with_defaults().expect("sandbox");

    let ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_param("format", LuaValue::String("env-d".to_owned()))
        .with_param("scope", LuaValue::String("prod".to_owned()));
    let res = sandbox
        .eval_with_host(&BuiltinConnector::Local.source(), &ctx)
        .expect("env-d plan");
    let mut plan = LocalExportPlan::from_lua_value(&res.value).expect("parse plan");
    apply_local_export(&root, &plan, &store).expect("apply env-d");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(root.join(".env.d"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(root.join(".env.d/prod"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let outside = temp_dir("local-dir-escape");
        std::os::unix::fs::symlink(&outside, root.join("sub")).expect("dir symlink");
        let dir_ctx = HostContext::new()
            .with_secrets(store.clone())
            .with_param("format", LuaValue::String("systemd".to_owned()))
            .with_param("target_path", LuaValue::String("sub/app.env".to_owned()));
        let dir_out = sandbox
            .eval_with_host(&BuiltinConnector::Local.source(), &dir_ctx)
            .unwrap();
        let dir_plan = LocalExportPlan::from_lua_value(&dir_out.value).unwrap();
        assert!(matches!(
            apply_local_export(&root, &dir_plan, &store),
            Err(SandboxError::LayoutError(_))
        ));
        let _ = fs::remove_dir_all(&outside);
    }

    for bad_path in [".git/config", "CON", "dir/NUL.env"] {
        let mut tampered = plan.clone();
        tampered.target_path = bad_path.to_owned();
        assert!(matches!(
            apply_local_export(&root, &tampered, &store),
            Err(SandboxError::LayoutError(_))
        ));
    }
    plan.entries[0].digest = "hmac:tampered".to_owned();
    assert!(matches!(
        apply_local_export(&root, &plan, &store),
        Err(SandboxError::LayoutError(_))
    ));
    let bad_scope = HostContext::new()
        .with_secrets(store)
        .with_param("format", LuaValue::String("dev-vars".to_owned()))
        .with_param("scope", LuaValue::String("../evil".to_owned()));
    assert!(matches!(
        sandbox.eval_with_host(&BuiltinConnector::Local.source(), &bad_scope),
        Err(SandboxError::Runtime(_))
    ));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wrangler_jsonc_handles_comment_like_strings_and_rejects_unterminated_comments() {
    let tricky = r#"{
        "vars": {
            "TRAP_BLOCK": "keep /* not a comment */ and \"escaped \\\" quote\",}",
            "TRAIL": "keep ,]",
        },
    }"#;
    let info =
        extract_wrangler_vars_from_str("wrangler.jsonc", tricky, None).expect("tricky jsonc");
    assert!(info.var_keys.contains("TRAP_BLOCK"));
    assert!(info.var_keys.contains("TRAIL"));

    let unterminated = r#"{"vars":{"A":"1"} /* missing close"#;
    assert!(matches!(
        extract_wrangler_vars_from_str("wrangler.jsonc", unterminated, None),
        Err(SandboxError::LayoutError(_))
    ));
    let strict_json_comment = r#"{ /* comment */ "vars": { "A": "1" } }"#;
    assert!(matches!(
        extract_wrangler_vars_from_str("wrangler.json", strict_json_comment, None),
        Err(SandboxError::LayoutError(_))
    ));
    let oversized = format!(r#"{{"name":"{}"}}"#, "x".repeat(512 * 1024));
    assert!(matches!(
        extract_wrangler_vars_from_str("wrangler.json", &oversized, None),
        Err(SandboxError::LayoutError(_))
    ));
}

#[test]
fn cloudflare_workers_rejects_bad_params_and_dry_runs() {
    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let cf_dns = FixedDns::new([104, 16, 132, 229]);
    let mut non_arr = BTreeMap::new();
    non_arr.insert("APP_SECRET".to_owned(), LuaValue::Bool(true));

    for bad_cf in [
        HostContext::new()
            .with_secrets(cf_test_store())
            .with_http_policy(
                BuiltinConnector::CloudflareWorkers
                    .default_http_policy()
                    .expect("policy"),
            )
            .with_dns_resolver(cf_dns.clone())
            .with_http_transport(QueueTransport::with_responses(vec![]))
            .with_param("account_id", LuaValue::String("acct-1".to_owned()))
            .with_param("script_name", LuaValue::String("worker".to_owned()))
            .with_param(
                "api_base",
                LuaValue::String("https://api.cloudflare.com/other#".to_owned()),
            ),
        HostContext::new()
            .with_secrets(cf_test_store())
            .with_http_policy(
                BuiltinConnector::CloudflareWorkers
                    .default_http_policy()
                    .expect("policy"),
            )
            .with_dns_resolver(cf_dns.clone())
            .with_http_transport(QueueTransport::with_responses(vec![]))
            .with_param("account_id", LuaValue::String("..".to_owned()))
            .with_param("script_name", LuaValue::String("worker".to_owned())),
        HostContext::new()
            .with_secrets(cf_test_store())
            .with_http_policy(
                BuiltinConnector::CloudflareWorkers
                    .default_http_policy()
                    .expect("policy"),
            )
            .with_dns_resolver(cf_dns.clone())
            .with_http_transport(QueueTransport::with_responses(vec![]))
            .with_param("account_id", LuaValue::String("acct-1".to_owned()))
            .with_param("script_name", LuaValue::String("worker".to_owned()))
            .with_param("wrangler_vars", LuaValue::Map(non_arr)),
    ] {
        assert!(matches!(
            sandbox.eval_with_host(&BuiltinConnector::CloudflareWorkers.source(), &bad_cf),
            Err(SandboxError::Runtime(_))
        ));
    }

    let dry_tx = QueueTransport::with_responses(vec![]);
    let dry_cf = HostContext::new()
        .with_secrets(cf_test_store())
        .with_http_policy(
            BuiltinConnector::CloudflareWorkers
                .default_http_policy()
                .expect("policy"),
        )
        .with_dns_resolver(cf_dns)
        .with_http_transport(dry_tx.clone())
        .with_param("account_id", LuaValue::String("acct-1".to_owned()))
        .with_param("script_name", LuaValue::String("worker".to_owned()))
        .with_param("dry_run", LuaValue::Bool(true));
    sandbox
        .eval_with_host(&BuiltinConnector::CloudflareWorkers.source(), &dry_cf)
        .expect("cf dry_run");
    assert!(dry_tx.captured().is_empty());
}

#[test]
fn github_actions_rejects_bad_params_and_redacts_errors() {
    let sandbox = Sandbox::with_defaults().expect("sandbox");
    let gh_dns = FixedDns::new([140, 82, 114, 6]);
    for bad_gh in [
        HostContext::new()
            .with_secrets(gh_test_store())
            .with_http_policy(
                BuiltinConnector::GithubActions
                    .default_http_policy()
                    .expect("policy"),
            )
            .with_dns_resolver(gh_dns.clone())
            .with_http_transport(QueueTransport::with_responses(vec![]))
            .with_param("scope", LuaValue::String("environment".to_owned()))
            .with_param("owner", LuaValue::String("o".to_owned()))
            .with_param("repo", LuaValue::String("r".to_owned()))
            .with_param("environment", LuaValue::String("..".to_owned())),
        HostContext::new()
            .with_secrets(gh_test_store())
            .with_http_policy(
                BuiltinConnector::GithubActions
                    .default_http_policy()
                    .expect("policy"),
            )
            .with_dns_resolver(gh_dns.clone())
            .with_http_transport(QueueTransport::with_responses(vec![]))
            .with_param("scope", LuaValue::String("organization".to_owned()))
            .with_param("owner", LuaValue::String("o".to_owned()))
            .with_param("visibility", LuaValue::String("public".to_owned())),
        HostContext::new()
            .with_secrets(gh_test_store())
            .with_http_policy(
                BuiltinConnector::GithubActions
                    .default_http_policy()
                    .expect("policy"),
            )
            .with_dns_resolver(gh_dns.clone())
            .with_http_transport(QueueTransport::with_responses(vec![]))
            .with_param("owner", LuaValue::String("o".to_owned()))
            .with_param("repo", LuaValue::String("r".to_owned()))
            .with_param(
                "api_base",
                LuaValue::String("https://api.github.com/x?".to_owned()),
            ),
    ] {
        assert!(matches!(
            sandbox.eval_with_host(&BuiltinConnector::GithubActions.source(), &bad_gh),
            Err(SandboxError::Runtime(_))
        ));
    }

    let err_resp = HttpWireResponse {
        status: 500,
        headers: BTreeMap::new(),
        body: format!("leak {FAKE_GH_TOKEN} {FAKE_ALPHA}").into_bytes(),
    };
    let fail_ctx = HostContext::new()
        .with_secrets(gh_test_store())
        .with_http_policy(
            BuiltinConnector::GithubActions
                .default_http_policy()
                .expect("policy"),
        )
        .with_dns_resolver(gh_dns)
        .with_http_transport(QueueTransport::with_responses(vec![err_resp]))
        .with_param("owner", LuaValue::String("o".to_owned()))
        .with_param("repo", LuaValue::String("r".to_owned()));
    let err = sandbox
        .eval_with_host(&BuiltinConnector::GithubActions.source(), &fail_ctx)
        .expect_err("500 must fail");
    let msg = err.to_string();
    assert!(!msg.contains(FAKE_GH_TOKEN));
    assert!(!msg.contains(FAKE_ALPHA));
}
