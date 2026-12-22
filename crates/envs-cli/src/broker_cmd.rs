//! `envs broker <opt-in|policy|run|audit>` owner control-plane commands (`docs/protocol/broker-v1.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::{Value, json};

use envs_crypto::hex::lower as hex_lower;
use envs_crypto::v5::entry_hash;
use envs_server::protocol::{decode_lower_hex_fixed as decode_hex_key, parse_uuidv7_strict};
use envs_store::Session;

use crate::args::Env;
use crate::broker_client::{BrokerClient, resolve_broker_origin};
use crate::broker_reconcile;
use crate::catalog::{
    CommonOpts, consume_common_flag, load_optional_profile, open_session, open_trust_store,
    report_store_error, resolve_catalog_path, unlock_resolved_identity,
};
use crate::hub_client::{HubClient, format_uuid, verify_receipt_in_memory};

pub const BROKER_USAGE: &str = "\
Usage: envs broker opt-in <status|enable|disable> [--acknowledge-mode2] [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker policy list [--broker <url>] [--json] [common]
       envs broker policy show <policy_id> [--broker <url>] [--json] [common]
       envs broker policy revoke <policy_id> [--broker <url>] [--json] [common]
       envs broker policy create --set <set> --repo-id <id> --owner-id <id> --job-workflow-ref <ref> --workflow-ref <ref> --git-ref <ref> --key <k>... [--expected-version <n>] [--environment <e>] [--event-name <ev>] [--runner-env <re>] [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker policy plan --file <manifest> [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker policy apply --file <manifest> [--plan-hash <sha256:...>] [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker doctor [--file <manifest>] [--fix-orphans] [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker run revoke <run_id> [--attempt <n>] [--broker <url>] [--json] [common]
       envs broker audit [--limit <n>] [--broker <url>] [--json] [common]\n";

#[derive(Debug, Deserialize)]
struct PrepareResponse {
    policy_id: String,
    reader_fingerprint: String,
    reader_x25519_hex: String,
    reader_ed25519_hex: String,
}

struct OwnerBrokerCtx {
    catalog_id: String,
    session: Session,
    identity: envs_crypto::provider::IdentityKey,
    client: BrokerClient,
}

pub fn run(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(noun) = args.next() else {
        let _ = writeln!(err, "envs: missing broker subcommand\n{BROKER_USAGE}");
        return ExitCode::from(2);
    };
    match noun.as_str() {
        "-h" | "--help" | "help" => {
            let _ = write!(out, "{BROKER_USAGE}");
            ExitCode::SUCCESS
        }
        "opt-in" => run_opt_in(&mut args, env, input, out, err),
        "policy" => run_policy(&mut args, env, input, out, err),
        "doctor" => broker_reconcile::run_doctor(args, env, input, out, err),
        "run" => run_run(&mut args, env, input, out, err),
        "audit" => run_audit(&mut args, env, input, out, err),
        other => {
            let _ = writeln!(
                err,
                "envs: unknown broker subcommand `{}`\n{BROKER_USAGE}",
                other.escape_debug()
            );
            ExitCode::from(2)
        }
    }
}

fn open_owner_ctx(
    common: &CommonOpts,
    broker_flag: Option<&str>,
    env: &Env,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<OwnerBrokerCtx, ExitCode> {
    let profile = load_optional_profile(env, err)?;
    let identity = unlock_resolved_identity(common, env, &profile, input, err)?;
    let catalog_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let session = open_session(&catalog_path, env, err)?;
    let catalog_id = format_uuid(&session.state().catalog_id);
    let origin = resolve_broker_origin(broker_flag, env);
    let client = BrokerClient::new(&origin).map_err(|msg| {
        let _ = writeln!(err, "envs: {msg}");
        ExitCode::from(2)
    })?;
    Ok(OwnerBrokerCtx {
        catalog_id,
        session,
        identity,
        client,
    })
}

fn print_reply(
    reply: &crate::hub_client::HttpReply,
    json_mode: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    if !(200..300).contains(&reply.status) {
        let (code, msg, _) = reply.parse_error();
        let _ = writeln!(err, "envs: broker error ({}, {code}): {msg}", reply.status);
        return ExitCode::FAILURE;
    }
    if json_mode {
        let _ = out.write_all(&reply.body);
        if !reply.body.ends_with(b"\n") {
            let _ = writeln!(out);
        }
        return ExitCode::SUCCESS;
    }
    if let Ok(val) = serde_json::from_slice::<Value>(&reply.body)
        && let Ok(pretty) = serde_json::to_string_pretty(&val)
    {
        let _ = writeln!(out, "{pretty}");
    } else {
        let _ = writeln!(out, "ok ({})", reply.status);
    }
    ExitCode::SUCCESS
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn run_opt_in(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(verb) = args.next() else {
        let _ = writeln!(
            err,
            "envs: expected `opt-in <status|enable|disable>`\n{BROKER_USAGE}"
        );
        return ExitCode::from(2);
    };
    let (method, path_suffix, need_body) = match verb.as_str() {
        "status" => ("GET", "opt-in", false),
        "enable" => ("POST", "opt-in", true),
        "disable" => ("DELETE", "opt-in", false),
        other => {
            let _ = writeln!(
                err,
                "envs: unknown opt-in verb `{}`\n{BROKER_USAGE}",
                other.escape_debug()
            );
            return ExitCode::from(2);
        }
    };
    let mut common = CommonOpts::default();
    let mut broker = None;
    let mut hub_origin: Option<String> = None;
    let mut acknowledge_mode2 = false;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "--broker" => match next_val(args, "--broker") {
                Ok(v) => broker = Some(v),
                Err(msg) => {
                    let _ = writeln!(err, "envs: {msg}");
                    return ExitCode::from(2);
                }
            },
            "--hub-origin" => match next_val(args, "--hub-origin") {
                Ok(v) => hub_origin = Some(v),
                Err(msg) => {
                    let _ = writeln!(err, "envs: {msg}");
                    return ExitCode::from(2);
                }
            },
            "--acknowledge-mode2" => acknowledge_mode2 = true,
            "--json" => json_mode = true,
            other => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
        }
    }
    if need_body && !acknowledge_mode2 {
        let _ = writeln!(
            err,
            "envs: `opt-in enable` requires `--acknowledge-mode2` (confirming that Mode 2 transiently decrypts delegated sets in Broker Worker RAM)"
        );
        return ExitCode::from(2);
    }
    let Ok(ctx) = open_owner_ctx(&common, broker.as_deref(), env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v1/catalogs/{}/{path_suffix}", ctx.catalog_id);
    let body = if need_body {
        match build_opt_in_enable_body(&ctx, env, hub_origin.as_deref(), err) {
            Ok(bytes) => bytes,
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };
    match ctx.client.request_signed(
        ctx.identity.identity(),
        method,
        &path,
        "",
        &ctx.catalog_id,
        &body,
    ) {
        Ok(reply) => print_reply(&reply, json_mode, out, err),
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn build_opt_in_enable_body(
    ctx: &OwnerBrokerCtx,
    env: &Env,
    hub_origin_flag: Option<&str>,
    err: &mut impl Write,
) -> Result<Vec<u8>, String> {
    let rows = ctx.session.catalog().rows().map_err(|e| e.to_string())?;
    let entries: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "seq": row.seq,
                "entry_hash": hex_lower(&entry_hash(&row.entry, &row.sig)),
                "entry_b64": B64.encode(&row.entry),
                "signature": hex_lower(&row.sig),
            })
        })
        .collect();
    let owner_x25519_hex = hex_lower(&ctx.identity.identity().x25519_public());
    let owner_ed25519_hex = hex_lower(&ctx.identity.identity().ed25519_public());

    let mut payload = serde_json::Map::new();
    payload.insert("acknowledge_mode2_trust_boundary".into(), Value::Bool(true));
    payload.insert("owner_x25519_hex".into(), Value::String(owner_x25519_hex));
    payload.insert("owner_ed25519_hex".into(), Value::String(owner_ed25519_hex));
    payload.insert("entries".into(), Value::Array(entries));

    let maybe_pin = match open_trust_store(env, err) {
        Ok(store) => store
            .load_hub_pin(&ctx.session.state().genesis_hash)
            .map_err(|e| e.to_string())?,
        Err(_) => None,
    };
    let origin = hub_origin_flag.or_else(|| maybe_pin.as_ref().map(|p| p.hub_origin.as_str()));
    if let Some(hub_url) = origin {
        let client = HubClient::new(hub_url)?;
        let head_path = format!("/v2/catalogs/{}/head", ctx.catalog_id);
        let reply = client.request_signed(
            ctx.identity.identity(),
            "GET",
            &head_path,
            "",
            Some(&ctx.catalog_id),
            &[],
            &[],
        )?;
        if !(200..300).contains(&reply.status) {
            return Err(format!(
                "hub /head failed with HTTP {} while fetching opt-in receipt proof",
                reply.status
            ));
        }
        let body_json: Value = serde_json::from_slice(&reply.body)
            .map_err(|e| format!("malformed hub /head response: {e}"))?;
        let receipt_val = body_json
            .get("receipt")
            .cloned()
            .ok_or("hub /head response missing signed receipt")?;
        if let Some(pin) = maybe_pin.as_ref().filter(|_| hub_origin_flag.is_none()) {
            let parsed_receipt: envs_server::SignedReceipt =
                serde_json::from_value(receipt_val.clone())
                    .map_err(|e| format!("invalid hub receipt JSON: {e}"))?;
            let now_ms = envs_server::error::now_utc_ms().map_err(|e| e.to_string())?;
            verify_receipt_in_memory(pin, &parsed_receipt, ctx.session.state(), now_ms)?;
        }
        payload.insert("hub_receipt".into(), receipt_val);
    }

    serde_json::to_vec(&Value::Object(payload)).map_err(|e| e.to_string())
}

fn run_policy(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(verb) = args.next() else {
        let _ = writeln!(
            err,
            "envs: expected `policy <list|show|revoke|create|plan|apply>`\n{BROKER_USAGE}"
        );
        return ExitCode::from(2);
    };
    match verb.as_str() {
        "list" => run_policy_list(args, env, input, out, err),
        "show" => run_policy_single(args, "GET", env, input, out, err),
        "revoke" => run_policy_single(args, "DELETE", env, input, out, err),
        "create" => run_policy_create(args, env, input, out, err),
        "plan" => broker_reconcile::run_policy_plan(args, env, input, out, err),
        "apply" => broker_reconcile::run_policy_apply(args, env, input, out, err),
        other => {
            let _ = writeln!(
                err,
                "envs: unknown broker policy verb `{}`\n{BROKER_USAGE}",
                other.escape_debug()
            );
            ExitCode::from(2)
        }
    }
}

fn run_policy_list(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut broker = None;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "--broker" => match next_val(args, "--broker") {
                Ok(v) => broker = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
        }
    }
    let Ok(ctx) = open_owner_ctx(&common, broker.as_deref(), env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v1/catalogs/{}/policies", ctx.catalog_id);
    match ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &path,
        "",
        &ctx.catalog_id,
        &[],
    ) {
        Ok(reply) => print_reply(&reply, json_mode, out, err),
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_policy_single(
    args: &mut impl Iterator<Item = String>,
    method: &str,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut policy_id: Option<String> = None;
    let mut common = CommonOpts::default();
    let mut broker = None;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "--broker" => match next_val(args, "--broker") {
                Ok(v) => broker = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other if other.starts_with('-') => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
            pos => {
                if policy_id.is_some() {
                    let _ = writeln!(err, "envs: unexpected argument {}", pos.escape_debug());
                    return ExitCode::from(2);
                }
                policy_id = Some(pos.to_owned());
            }
        }
    }
    let Some(pid) = policy_id else {
        let _ = writeln!(err, "envs: missing <policy_id>\n{BROKER_USAGE}");
        return ExitCode::from(2);
    };
    if let Err(e) = parse_uuidv7_strict(&pid) {
        let _ = writeln!(err, "envs: invalid policy UUIDv7: {e}");
        return ExitCode::from(2);
    }
    let Ok(ctx) = open_owner_ctx(&common, broker.as_deref(), env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v1/catalogs/{}/policies/{pid}", ctx.catalog_id);
    match ctx.client.request_signed(
        ctx.identity.identity(),
        method,
        &path,
        "",
        &ctx.catalog_id,
        &[],
    ) {
        Ok(reply) => print_reply(&reply, json_mode, out, err),
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Default)]
struct PolicyCreateArgs {
    common: CommonOpts,
    broker: Option<String>,
    repo_id: Option<String>,
    owner_id: Option<String>,
    job_workflow_ref: Option<String>,
    workflow_ref: Option<String>,
    git_ref: Option<String>,
    environment: Option<String>,
    event_name: Option<String>,
    runner_env: Option<String>,
    expected_version: u64,
    keys: Vec<String>,
    json_mode: bool,
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && key != "__proto__"
        && key != "constructor"
        && key != "prototype"
        && !key.contains('=')
        && !key.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn parse_policy_create(
    args: &mut impl Iterator<Item = String>,
) -> Result<PolicyCreateArgs, String> {
    let mut out = PolicyCreateArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--broker" => out.broker = Some(next_val(args, "--broker")?),
            "--repo-id" => out.repo_id = Some(next_val(args, "--repo-id")?),
            "--owner-id" => out.owner_id = Some(next_val(args, "--owner-id")?),
            "--job-workflow-ref" => {
                out.job_workflow_ref = Some(next_val(args, "--job-workflow-ref")?);
            }
            "--workflow-ref" => out.workflow_ref = Some(next_val(args, "--workflow-ref")?),
            "--git-ref" => out.git_ref = Some(next_val(args, "--git-ref")?),
            "--environment" => out.environment = Some(next_val(args, "--environment")?),
            "--event-name" => out.event_name = Some(next_val(args, "--event-name")?),
            "--runner-env" => out.runner_env = Some(next_val(args, "--runner-env")?),
            "--expected-version" => {
                let raw = next_val(args, "--expected-version")?;
                out.expected_version = raw
                    .parse::<u64>()
                    .map_err(|_| "--expected-version must be a non-negative integer".to_owned())?;
            }
            "--key" => out.keys.push(next_val(args, "--key")?),
            "--hub-origin" => {
                let _ = next_val(args, "--hub-origin")?;
            }
            "--json" => out.json_mode = true,
            other => return Err(format!("unknown option {}", other.escape_debug())),
        }
    }
    let Some(repo_id) = out.repo_id.as_deref() else {
        return Err("policy create requires --set, --repo-id, --owner-id, --job-workflow-ref, --workflow-ref, --git-ref, and at least one --key".to_owned());
    };
    let Some(owner_id) = out.owner_id.as_deref() else {
        return Err("policy create requires --owner-id".to_owned());
    };
    let Some(job_wf) = out.job_workflow_ref.as_deref() else {
        return Err("policy create requires --job-workflow-ref".to_owned());
    };
    let Some(caller_wf) = out.workflow_ref.as_deref() else {
        return Err("policy create requires --workflow-ref".to_owned());
    };
    if out.common.set.is_none() || out.git_ref.is_none() || out.keys.is_empty() {
        return Err(
            "policy create requires --set, --repo-id, --owner-id, --job-workflow-ref, --workflow-ref, --git-ref, and at least one --key"
                .to_owned(),
        );
    }
    if !repo_id.bytes().all(|b| b.is_ascii_digit()) || !owner_id.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("--repo-id and --owner-id must be strict ASCII digits".to_owned());
    }
    if job_wf.contains('*') || caller_wf.contains('*') {
        return Err(
            "--job-workflow-ref and --workflow-ref must not contain '*' wildcards".to_owned(),
        );
    }
    if let Some(ref git_ref) = out.git_ref
        && (git_ref.contains('*') || !git_ref.starts_with("refs/"))
    {
        return Err("--git-ref must start with `refs/` and must not contain '*'".to_owned());
    }
    if let Some(ref ev) = out.event_name
        && matches!(
            ev.as_str(),
            "pull_request"
                | "pull_request_target"
                | "pull_request_review"
                | "pull_request_review_comment"
        )
    {
        return Err(format!("untrusted --event-name `{ev}` is disallowed"));
    }
    let mut seen = BTreeSet::new();
    for k in &out.keys {
        if !is_valid_env_key(k) {
            return Err(format!("invalid --key name `{}`", k.escape_debug()));
        }
        if !seen.insert(k.clone()) {
            return Err(format!("duplicate --key `{}`", k.escape_debug()));
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn run_policy_create(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_policy_create(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{BROKER_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(mut ctx) = open_owner_ctx(&parsed.common, parsed.broker.as_deref(), env, input, err)
    else {
        return ExitCode::FAILURE;
    };
    let set_name = parsed.common.set.as_deref().unwrap_or_default();
    let Some(set_meta) = ctx.session.state().set_by_name(set_name).cloned() else {
        let _ = writeln!(
            err,
            "envs: unknown set `{}` in local catalog",
            set_name.escape_debug()
        );
        return ExitCode::FAILURE;
    };
    let set_id = format_uuid(&set_meta.id);

    let prep_path = format!("/v1/catalogs/{}/policies/prepare", ctx.catalog_id);
    let prep_reply = match ctx.client.request_signed(
        ctx.identity.identity(),
        "POST",
        &prep_path,
        "",
        &ctx.catalog_id,
        b"{}",
    ) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if prep_reply.status != 200 {
        return print_reply(&prep_reply, parsed.json_mode, out, err);
    }
    let Ok(prep) = serde_json::from_slice::<PrepareResponse>(&prep_reply.body) else {
        let _ = writeln!(err, "envs: malformed prepare response");
        return ExitCode::FAILURE;
    };
    let Ok(x_pub) = decode_hex_key(&prep.reader_x25519_hex) else {
        let _ = writeln!(err, "envs: invalid reader_x25519_hex from broker");
        return ExitCode::FAILURE;
    };
    let Ok(ed_pub) = decode_hex_key(&prep.reader_ed25519_hex) else {
        let _ = writeln!(err, "envs: invalid reader_ed25519_hex from broker");
        return ExitCode::FAILURE;
    };

    let label = format!("envs-broker:{}", prep.policy_id);
    let fp = match ctx.session.identity_add(
        ctx.identity.identity(),
        &x_pub,
        &ed_pub,
        envs_core::op::Role::Reader,
        &label,
    ) {
        Ok(fp) => fp,
        Err(e) => return report_store_error(err, &e),
    };
    if fp != prep.reader_fingerprint {
        let _ = writeln!(err, "envs: reader fingerprint mismatch from broker");
        return ExitCode::FAILURE;
    }
    if let Err(e) = ctx
        .session
        .set_grant(ctx.identity.identity(), set_name, &fp)
    {
        return report_store_error(err, &e);
    }

    let put_path = format!(
        "/v1/catalogs/{}/policies/{}",
        ctx.catalog_id, prep.policy_id
    );
    let put_body = json!({
        "expected_policy_version": parsed.expected_version,
        "reader_fingerprint": prep.reader_fingerprint,
        "set_id": set_id,
        "set_name": set_name,
        "repository_owner_id": parsed.owner_id,
        "repository_id": parsed.repo_id,
        "job_workflow_ref": parsed.job_workflow_ref,
        "workflow_ref": parsed.workflow_ref,
        "ref": parsed.git_ref,
        "environment": parsed.environment,
        "event_name": parsed.event_name,
        "runner_environment": parsed.runner_env,
        "allowed_keys": parsed.keys,
    });
    let put_bytes = serde_json::to_vec(&put_body).unwrap_or_default();
    match ctx.client.request_signed(
        ctx.identity.identity(),
        "PUT",
        &put_path,
        "",
        &ctx.catalog_id,
        &put_bytes,
    ) {
        Ok(reply) => {
            if !parsed.json_mode && (200..300).contains(&reply.status) {
                let _ = writeln!(
                    out,
                    "created broker policy {} (reader={}); run `envs hub push` to publish the reader grant to Hub v2",
                    prep.policy_id, prep.reader_fingerprint
                );
            }
            print_reply(&reply, parsed.json_mode, out, err)
        }
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_run(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    if args.next().as_deref() != Some("revoke") {
        let _ = writeln!(
            err,
            "envs: expected `envs broker run revoke <run_id>`\n{BROKER_USAGE}"
        );
        return ExitCode::from(2);
    }
    let mut run_id: Option<String> = None;
    let mut attempt: Option<String> = None;
    let mut common = CommonOpts::default();
    let mut broker = None;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "--attempt" => match next_val(args, "--attempt") {
                Ok(v) => attempt = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--broker" => match next_val(args, "--broker") {
                Ok(v) => broker = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other if other.starts_with('-') => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
            pos => {
                if run_id.is_some() {
                    let _ = writeln!(err, "envs: unexpected argument {}", pos.escape_debug());
                    return ExitCode::from(2);
                }
                run_id = Some(pos.to_owned());
            }
        }
    }
    let Some(rid) = run_id else {
        let _ = writeln!(err, "envs: missing <run_id>\n{BROKER_USAGE}");
        return ExitCode::from(2);
    };
    if !rid.bytes().all(|b| b.is_ascii_digit()) {
        let _ = writeln!(err, "envs: run_id must be numeric");
        return ExitCode::from(2);
    }
    let Ok(ctx) = open_owner_ctx(&common, broker.as_deref(), env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v1/catalogs/{}/runs/{rid}/revoke", ctx.catalog_id);
    let body = serde_json::to_vec(&json!({ "run_attempt": attempt })).unwrap_or_default();
    match ctx.client.request_signed(
        ctx.identity.identity(),
        "POST",
        &path,
        "",
        &ctx.catalog_id,
        &body,
    ) {
        Ok(reply) => print_reply(&reply, json_mode, out, err),
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_audit(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut broker = None;
    let mut limit = "50".to_owned();
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "--broker" => match next_val(args, "--broker") {
                Ok(v) => broker = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--limit" => match next_val(args, "--limit") {
                Ok(v) if v.bytes().all(|b| b.is_ascii_digit()) => limit = v,
                Ok(_) => {
                    let _ = writeln!(err, "envs: --limit must be numeric");
                    return ExitCode::from(2);
                }
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
        }
    }
    let Ok(ctx) = open_owner_ctx(&common, broker.as_deref(), env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v1/catalogs/{}/audit", ctx.catalog_id);
    let mut params = BTreeMap::new();
    params.insert("limit", limit);
    let query = format!("limit={}", params.get("limit").map_or("50", String::as_str));
    match ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &path,
        &query,
        &ctx.catalog_id,
        &[],
    ) {
        Ok(reply) => print_reply(&reply, json_mode, out, err),
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}
