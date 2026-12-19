//! Connector push and drift-status commands: `push` and `status`.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use envs_crypto::hex;
use envs_lua::{
    BuiltinConnector, ConnectorPushSummary, HostContext, LuaValue, Sandbox, SandboxConfig,
    extract_pushed_metadata, extract_wrangler_vars,
};
use envs_store::{CatalogEntryRef, PushLedgerEntry, Unlock};

use crate::args::Env;
use crate::catalog::{
    CommonOpts, consume_common_flag, current_timestamp, open_push_ledger, report_read_error,
    report_store_error, resolve_set_name, resolve_set_secrets_with_digests,
};
use crate::ingest_cmd::{build_secret_store, open_set_context, run_local_export_plan, set_once};

pub const PUSH_USAGE: &str = "Usage: envs push <local|cloudflare-workers|github-actions> \
[--param <k=v>]... [--dir <root>] [--wrangler-env <name>] [--set <set>] [--dry-run] [common]\n";

pub const STATUS_USAGE: &str = "Usage: envs status --target <target_id> [--scope <scope>] \
[--set <set>] [--exit-code] [common]\n";

#[derive(Debug, Default)]
struct PushArgs {
    common: CommonOpts,
    connector: Option<String>,
    params: BTreeMap<String, String>,
    dir: Option<String>,
    wrangler_env: Option<String>,
    dry_run: bool,
}

#[derive(Debug, Default)]
struct StatusArgs {
    common: CommonOpts,
    target: Option<String>,
    scope: Option<String>,
    exit_code: bool,
}

fn parse_push(mut args: impl Iterator<Item = String>) -> Result<PushArgs, String> {
    let mut out = PushArgs::default();
    while let Some(arg) = args.next() {
        if arg == "--set" && out.common.set.is_some() {
            return Err("duplicate --set option".to_owned());
        }
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--param" => insert_param(&mut out.params, &mut args)?,
            "--dir" => set_once(
                &mut out.dir,
                &mut args,
                "--dir needs a directory path",
                "--dir",
            )?,
            "--wrangler-env" => set_once(
                &mut out.wrangler_env,
                &mut args,
                "--wrangler-env needs an env name",
                "--wrangler-env",
            )?,
            "--dry-run" => out.dry_run = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if out.connector.is_none() => out.connector = Some(arg),
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    let Some(name) = out.connector.as_deref() else {
        return Err(
            "missing connector name (local, cloudflare-workers, or github-actions)".to_owned(),
        );
    };
    if BuiltinConnector::by_name(name).is_none() {
        return Err(format!("unknown connector {}", name.escape_debug()));
    }
    Ok(out)
}

fn insert_param(
    params: &mut BTreeMap<String, String>,
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let raw = args.next().ok_or("--param needs <key=value>")?;
    let (key, val) = raw.split_once('=').ok_or("--param needs <key=value>")?;
    if key.is_empty() || key.chars().any(char::is_control) || val.chars().any(char::is_control) {
        return Err("invalid --param key or value".to_owned());
    }
    if matches!(key, "dry_run" | "api_base" | "wrangler_vars") {
        return Err(format!(
            "--param cannot override reserved key {}",
            key.escape_debug()
        ));
    }
    if params.insert(key.to_owned(), val.to_owned()).is_some() {
        return Err(format!("duplicate --param {}", key.escape_debug()));
    }
    Ok(())
}

fn parse_status(mut args: impl Iterator<Item = String>) -> Result<StatusArgs, String> {
    let mut out = StatusArgs::default();
    while let Some(arg) = args.next() {
        if arg == "--set" && out.common.set.is_some() {
            return Err("duplicate --set option".to_owned());
        }
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--target" => {
                set_once(
                    &mut out.target,
                    &mut args,
                    "--target needs a target_id",
                    "--target",
                )?;
            }
            "--scope" => {
                set_once(
                    &mut out.scope,
                    &mut args,
                    "--scope needs a scope name",
                    "--scope",
                )?;
            }
            "--exit-code" => out.exit_code = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if out.target.as_deref().is_none_or(str::is_empty) {
        return Err("--target is required".to_owned());
    }
    Ok(out)
}

pub fn run_push(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_push(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{PUSH_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(connector) = parsed
        .connector
        .as_deref()
        .and_then(BuiltinConnector::by_name)
    else {
        return ExitCode::from(2);
    };
    if connector != BuiltinConnector::CloudflareWorkers && parsed.wrangler_env.is_some() {
        let _ = writeln!(
            err,
            "envs: --wrangler-env applies only to cloudflare-workers\n{PUSH_USAGE}"
        );
        return ExitCode::from(2);
    }
    let (session, key, profile) = match open_set_context(&parsed.common, env, input, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    let dir = parsed.dir.unwrap_or_else(|| ".".to_owned());
    if connector == BuiltinConnector::Local {
        let mut params: BTreeMap<String, LuaValue> = parsed
            .params
            .into_iter()
            .map(|(k, v)| (k, LuaValue::String(v)))
            .collect();
        params
            .entry("scope".to_owned())
            .or_insert_with(|| LuaValue::String(set_name.clone()));
        params.insert("dry_run".to_owned(), LuaValue::Bool(parsed.dry_run));
        return run_local_export_plan(
            &session,
            &key,
            &set_name,
            Path::new(&dir),
            params,
            env,
            out,
            err,
        );
    }
    run_remote_push(
        connector,
        &session,
        &key,
        &set_name,
        Path::new(&dir),
        parsed.wrangler_env.as_deref(),
        parsed.params,
        parsed.dry_run,
        env,
        out,
        err,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_remote_push(
    connector: BuiltinConnector,
    session: &envs_store::Session,
    key: &envs_crypto::provider::IdentityKey,
    set_name: &str,
    dir: &Path,
    wrangler_env: Option<&str>,
    raw_params: BTreeMap<String, String>,
    dry_run: bool,
    env: &Env,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let (store, meta) = match build_secret_store(session, key, set_name, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let mut params: BTreeMap<String, LuaValue> = raw_params
        .into_iter()
        .map(|(k, v)| (k, LuaValue::String(v)))
        .collect();
    if connector == BuiltinConnector::CloudflareWorkers
        && let Err(code) = attach_wrangler_vars(dir, wrangler_env, &mut params, err)
    {
        return code;
    }
    params.insert("dry_run".to_owned(), LuaValue::Bool(dry_run));
    let mut ctx = HostContext::new().with_secrets(store).with_params(params);
    if !dry_run {
        match connector.default_http_policy() {
            Ok(policy) => ctx = ctx.with_http_policy(policy),
            Err(e) => {
                let _ = writeln!(err, "envs: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let outcome = match Sandbox::new(SandboxConfig::default())
        .and_then(|vm| vm.eval_with_host(&connector.source(), &ctx))
    {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };
    let summary = match extract_pushed_metadata(&outcome.value) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !summary.dry_run
        && !summary.pushed.is_empty()
        && let Err(code) = record_remote_push(connector, &summary, &meta, env, err)
    {
        return code;
    }
    print_push_summary(&summary, out)
}

fn attach_wrangler_vars(
    dir: &Path,
    wrangler_env: Option<&str>,
    params: &mut BTreeMap<String, LuaValue>,
    err: &mut impl Write,
) -> Result<(), ExitCode> {
    let info = extract_wrangler_vars(dir, wrangler_env).map_err(|e| {
        let _ = writeln!(err, "envs: {e}");
        ExitCode::FAILURE
    })?;
    if !info.var_keys.is_empty() {
        params.insert(
            "wrangler_vars".to_owned(),
            LuaValue::Array(info.var_keys.into_iter().map(LuaValue::String).collect()),
        );
    }
    Ok(())
}

fn record_remote_push(
    connector: BuiltinConnector,
    summary: &ConnectorPushSummary,
    meta: &HashMap<String, (u64, String)>,
    env: &Env,
    err: &mut impl Write,
) -> Result<(), ExitCode> {
    let mut ledger = open_push_ledger(env, err)?;
    let conn_digest = format!("sha256:{}", hex::lower(connector.digest().as_bytes()));
    let ts = current_timestamp();
    let mut rows = Vec::with_capacity(summary.pushed.len());
    for item in &summary.pushed {
        let Some((ver, kdigest)) = meta.get(&item.name) else {
            continue;
        };
        rows.push(PushLedgerEntry {
            target_id: summary.target_id.clone(),
            connector_name: connector.name().to_owned(),
            connector_digest: conn_digest.clone(),
            scope: summary.scope.clone(),
            secret_name: item.name.clone(),
            version_id: *ver,
            keyed_digest: kdigest.clone(),
            pushed_at: ts.clone(),
        });
    }
    ledger
        .record_push(&rows)
        .map_err(|e| report_store_error(err, &e))
}

fn print_push_summary(summary: &ConnectorPushSummary, out: &mut impl Write) -> ExitCode {
    if writeln!(
        out,
        "pushed connector={} target=\"{}\" scope=\"{}\" dry_run={} required={} pushed={}",
        summary.connector,
        summary.target_id.escape_debug(),
        summary.scope.escape_debug(),
        summary.dry_run,
        summary.secrets_required.len(),
        summary.pushed.len()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    for item in &summary.pushed {
        if writeln!(
            out,
            "  {} version={}",
            item.name.escape_debug(),
            item.version
        )
        .is_err()
        {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

pub fn run_status(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_status(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{STATUS_USAGE}");
            return ExitCode::from(2);
        }
    };
    let (session, key, profile) = match open_set_context(&parsed.common, env, input, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    let scope = parsed.scope.unwrap_or(set_name.clone());
    let catalog_refs = match collect_catalog_refs(&session, &key, &set_name, err) {
        Ok(refs) => refs,
        Err(code) => return code,
    };
    let ledger = match open_push_ledger(env, err) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let target_id = parsed.target.as_deref().unwrap_or_default();
    let report = match ledger.drift(target_id, &scope, &catalog_refs) {
        Ok(r) => r,
        Err(e) => return report_store_error(err, &e),
    };
    if !write_drift_report(&report, out) {
        return ExitCode::FAILURE;
    }
    if parsed.exit_code && report.has_drift() {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

fn collect_catalog_refs(
    session: &envs_store::Session,
    key: &envs_crypto::provider::IdentityKey,
    set_name: &str,
    err: &mut impl Write,
) -> Result<Vec<CatalogEntryRef>, ExitCode> {
    let resolved = match session.keys(Unlock::Identity(key.identity())) {
        Ok(access) => {
            match resolve_set_secrets_with_digests(session, &access, set_name, &current_timestamp())
            {
                Ok(items) => items,
                Err(e) => return Err(report_read_error(err, &e)),
            }
        }
        Err(e) => return Err(report_read_error(err, &e)),
    };
    Ok(resolved
        .into_iter()
        .map(
            |(secret_name, version_id, _val, keyed_digest)| CatalogEntryRef {
                secret_name,
                version_id,
                keyed_digest,
            },
        )
        .collect())
}

fn write_drift_report(report: &envs_store::DriftReport, out: &mut impl Write) -> bool {
    if writeln!(
        out,
        "status target=\"{}\" scope=\"{}\" in-sync={} stale={} missing={} extra={}",
        report.target_id.escape_debug(),
        report.scope.escape_debug(),
        report.in_sync_count(),
        report.stale_count(),
        report.missing_count(),
        report.extra_count()
    )
    .is_err()
    {
        return false;
    }
    for entry in &report.entries {
        let cat_ver = entry
            .catalog_version
            .map_or_else(|| "-".to_owned(), |v| v.to_string());
        let led_ver = entry
            .ledger_version
            .map_or_else(|| "-".to_owned(), |v| v.to_string());
        let pushed_at = entry.pushed_at.as_deref().unwrap_or("-");
        if writeln!(
            out,
            "  {} {} catalog={cat_ver} ledger={led_ver} pushed_at={pushed_at}",
            entry.kind.as_str(),
            entry.secret_name.escape_debug()
        )
        .is_err()
        {
            return false;
        }
    }
    true
}
