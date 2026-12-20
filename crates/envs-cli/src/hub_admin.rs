//! Hub v2 owner control-plane commands: `schedule`, `oidc`, `webhook`, and `audit`.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use envs_server::protocol::parse_uuidv7_strict;

use crate::args::Env;
use crate::catalog::{CommonOpts, consume_common_flag};
use crate::hub_client::format_uuid;
use crate::hub_cmd::{HubCtx, open_hub_ctx, parse_u32_flag, parse_u64_flag, report_http_err};
use crate::ingest_cmd::set_once;

pub const ADMIN_USAGE: &str = "\
Usage: envs hub schedule set <set|uuid> --interval <days> [--warn <days>] [common]
       envs hub oidc <list|add|rm> ...
         envs hub oidc list [common]
         envs hub oidc add --provider <p> --issuer <url> [--subject <s>] [--claim <k=v>]... --set-scope <set|uuid>... [common]
         envs hub oidc rm <binding_id> [common]
       envs hub webhook <list|add|rm> ...
         envs hub webhook list [common]
         envs hub webhook add --url <https://...> --event <name>... [common]
         envs hub webhook rm <webhook_id> [common]
       envs hub audit [--after-seq <n>] [--limit <n>] [common]\n";

pub fn run(
    subcmd: &str,
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    match subcmd {
        "schedule" => run_schedule(&mut args, env, input, out, err),
        "oidc" => run_oidc(&mut args, env, input, out, err),
        "webhook" => run_webhook(&mut args, env, input, out, err),
        "audit" => run_audit(&mut args, env, input, out, err),
        other => {
            let _ = writeln!(err, "envs: unknown hub subcommand `{other}`\n{ADMIN_USAGE}");
            ExitCode::from(2)
        }
    }
}

fn resolve_set_uuid(ctx: &HubCtx, raw: &str) -> Result<String, String> {
    if parse_uuidv7_strict(raw).is_ok() {
        return Ok(raw.to_owned());
    }
    let set = ctx.session.state().set_by_name(raw).ok_or_else(|| {
        format!(
            "unknown set `{}` (pass a set name or UUIDv7)",
            raw.escape_debug()
        )
    })?;
    Ok(format_uuid(&set.id))
}

fn run_schedule(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    if args.next().as_deref() != Some("set") {
        let _ = writeln!(
            err,
            "envs: expected `envs hub schedule set <set|uuid> --interval <days>`\n{ADMIN_USAGE}"
        );
        return ExitCode::from(2);
    }
    let parsed = match parse_schedule_set(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_hub_ctx(&parsed.common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let set_uuid = match resolve_set_uuid(&ctx, &parsed.target) {
        Ok(u) => u,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let path = format!("/v2/catalogs/{}/schedules/{set_uuid}", ctx.catalog_id);
    let body = json!({
        "interval_days": parsed.interval_days,
        "warn_days": parsed.warn_days,
    });
    let Ok(bytes) = serde_json::to_vec(&body) else {
        let _ = writeln!(err, "envs: cannot serialize schedule payload");
        return ExitCode::FAILURE;
    };
    let reply = match ctx.signed("PUT", &path, "", &bytes) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 200 {
        return report_http_err(&reply, err);
    }
    let _ = writeln!(
        out,
        "schedule updated: set={set_uuid} interval_days={} warn_days={}",
        parsed.interval_days, parsed.warn_days
    );
    ExitCode::SUCCESS
}

struct ScheduleSetArgs {
    common: CommonOpts,
    target: String,
    interval_days: u32,
    warn_days: u32,
}

fn parse_schedule_set(args: &mut impl Iterator<Item = String>) -> Result<ScheduleSetArgs, String> {
    let mut common = CommonOpts::default();
    let mut target = None;
    let mut interval_days = None;
    let mut warn_days = 0u32;
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, args, &mut common)? {
            continue;
        }
        match arg.as_str() {
            "--interval" => interval_days = Some(parse_u32_flag(args, "--interval")?),
            "--warn" => warn_days = parse_u32_flag(args, "--warn")?,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if target.is_none() => target = Some(arg),
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    Ok(ScheduleSetArgs {
        common,
        target: target.ok_or("missing <set|uuid> target")?,
        interval_days: interval_days.ok_or("missing --interval <days>")?,
        warn_days,
    })
}

fn run_oidc(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    match args.next().as_deref() {
        Some("list") => oidc_list(args, env, input, out, err),
        Some("add") => oidc_add(args, env, input, out, err),
        Some("rm") => oidc_rm(args, env, input, out, err),
        _ => {
            let _ = writeln!(err, "envs: expected `oidc <list|add|rm>`\n{ADMIN_USAGE}");
            ExitCode::from(2)
        }
    }
}

fn parse_common_only(args: &mut impl Iterator<Item = String>) -> Result<CommonOpts, String> {
    let mut common = CommonOpts::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, args, &mut common)? {
            continue;
        }
        return Err(format!("unexpected argument {}", arg.escape_debug()));
    }
    Ok(common)
}

#[derive(Deserialize)]
struct OidcBindingView {
    binding_id: String,
    provider: String,
    issuer: String,
    subject: Option<String>,
    set_scope: Vec<String>,
}

#[derive(Deserialize)]
struct OidcListView {
    bindings: Vec<OidcBindingView>,
}

fn oidc_list(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let common = match parse_common_only(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v2/catalogs/{}/oidc-bindings", ctx.catalog_id);
    let reply = match ctx.signed("GET", &path, "", &[]) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 200 {
        return report_http_err(&reply, err);
    }
    let Ok(list) = serde_json::from_slice::<OidcListView>(&reply.body) else {
        let _ = writeln!(err, "envs: malformed OIDC bindings JSON from hub");
        return ExitCode::FAILURE;
    };
    for b in list.bindings {
        let sub = b.subject.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "{}\t{}\t{}\tsub={}\tsets={}",
            b.binding_id,
            b.provider,
            b.issuer,
            sub,
            b.set_scope.join(",")
        );
    }
    ExitCode::SUCCESS
}

#[derive(Default)]
struct OidcAddArgs {
    common: CommonOpts,
    provider: Option<String>,
    issuer: Option<String>,
    subject: Option<String>,
    claims: BTreeMap<String, String>,
    set_scope: Vec<String>,
}

fn parse_oidc_add(args: &mut impl Iterator<Item = String>) -> Result<OidcAddArgs, String> {
    let mut out = OidcAddArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--provider" => set_once(
                &mut out.provider,
                args,
                "--provider needs a value",
                "--provider",
            )?,
            "--issuer" => set_once(&mut out.issuer, args, "--issuer needs a URL", "--issuer")?,
            "--subject" => set_once(
                &mut out.subject,
                args,
                "--subject needs a value",
                "--subject",
            )?,
            "--claim" => {
                let raw = args.next().ok_or("--claim needs <k=v>")?;
                let Some((k, v)) = raw.split_once('=') else {
                    return Err("--claim requires <k=v>".into());
                };
                if k.is_empty() {
                    return Err("--claim key cannot be empty".into());
                }
                out.claims.insert(k.to_owned(), v.to_owned());
            }
            "--set-scope" => {
                let val = args
                    .next()
                    .ok_or("--set-scope needs a set name or UUIDv7")?;
                out.set_scope.push(val);
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if out.provider.is_none() || out.issuer.is_none() || out.set_scope.is_empty() {
        return Err("oidc add requires --provider, --issuer, and at least one --set-scope".into());
    }
    Ok(out)
}

fn oidc_add(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_oidc_add(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_hub_ctx(&parsed.common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let mut scope_uuids = Vec::with_capacity(parsed.set_scope.len());
    for raw in &parsed.set_scope {
        match resolve_set_uuid(&ctx, raw) {
            Ok(u) => scope_uuids.push(u),
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::from(2);
            }
        }
    }
    let body = json!({
        "provider": parsed.provider,
        "issuer": parsed.issuer,
        "subject": parsed.subject,
        "claims": parsed.claims,
        "set_scope": scope_uuids,
    });
    let Ok(bytes) = serde_json::to_vec(&body) else {
        let _ = writeln!(err, "envs: cannot serialize OIDC binding payload");
        return ExitCode::FAILURE;
    };
    let path = format!("/v2/catalogs/{}/oidc-bindings", ctx.catalog_id);
    let reply = match ctx.signed("POST", &path, "", &bytes) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 201 {
        return report_http_err(&reply, err);
    }
    let Ok(created) = serde_json::from_slice::<OidcBindingView>(&reply.body) else {
        let _ = writeln!(err, "envs: malformed OIDC binding create response");
        return ExitCode::FAILURE;
    };
    let _ = writeln!(out, "oidc binding created: {}", created.binding_id);
    ExitCode::SUCCESS
}

fn oidc_rm(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    run_delete_resource(args, env, input, out, err, "oidc-bindings", "binding_id")
}

fn run_webhook(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    match args.next().as_deref() {
        Some("list") => webhook_list(args, env, input, out, err),
        Some("add") => webhook_add(args, env, input, out, err),
        Some("rm") => webhook_rm(args, env, input, out, err),
        _ => {
            let _ = writeln!(err, "envs: expected `webhook <list|add|rm>`\n{ADMIN_USAGE}");
            ExitCode::from(2)
        }
    }
}

#[derive(Deserialize)]
struct WebhookView {
    webhook_id: String,
    url: String,
    events: Vec<String>,
}

#[derive(Deserialize)]
struct WebhookListView {
    webhooks: Vec<WebhookView>,
}

fn de_zeroizing<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

#[derive(Deserialize)]
struct WebhookCreatedView {
    webhook_id: String,
    #[serde(deserialize_with = "de_zeroizing")]
    secret: Zeroizing<String>,
}

fn webhook_list(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let common = match parse_common_only(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v2/catalogs/{}/webhooks", ctx.catalog_id);
    let reply = match ctx.signed("GET", &path, "", &[]) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 200 {
        return report_http_err(&reply, err);
    }
    let Ok(list) = serde_json::from_slice::<WebhookListView>(&reply.body) else {
        let _ = writeln!(err, "envs: malformed webhooks JSON from hub");
        return ExitCode::FAILURE;
    };
    for w in list.webhooks {
        let _ = writeln!(
            out,
            "{}\t{}\tevents={}",
            w.webhook_id,
            w.url,
            w.events.join(",")
        );
    }
    ExitCode::SUCCESS
}

#[derive(Default)]
struct WebhookAddArgs {
    common: CommonOpts,
    url: Option<String>,
    events: Vec<String>,
}

fn parse_webhook_add(args: &mut impl Iterator<Item = String>) -> Result<WebhookAddArgs, String> {
    let mut out = WebhookAddArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--url" => set_once(&mut out.url, args, "--url needs an HTTPS URL", "--url")?,
            "--event" => out.events.push(args.next().ok_or("--event needs a name")?),
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if out.url.is_none() || out.events.is_empty() {
        return Err("webhook add requires --url and at least one --event".into());
    }
    Ok(out)
}

fn webhook_add(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_webhook_add(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_hub_ctx(&parsed.common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let body = json!({ "url": parsed.url, "events": parsed.events });
    let Ok(bytes) = serde_json::to_vec(&body) else {
        let _ = writeln!(err, "envs: cannot serialize webhook payload");
        return ExitCode::FAILURE;
    };
    let path = format!("/v2/catalogs/{}/webhooks", ctx.catalog_id);
    let mut reply = match ctx.signed("POST", &path, "", &bytes) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 201 {
        return report_http_err(&reply, err);
    }
    let parsed_resp = serde_json::from_slice::<WebhookCreatedView>(&reply.body);
    reply.body.zeroize();
    let Ok(created) = parsed_resp else {
        let _ = writeln!(err, "envs: malformed webhook create response");
        return ExitCode::FAILURE;
    };
    let _ = writeln!(
        out,
        "webhook created: {}\nsecret (shown once): {}",
        created.webhook_id,
        created.secret.as_str()
    );
    ExitCode::SUCCESS
}

fn webhook_rm(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    run_delete_resource(args, env, input, out, err, "webhooks", "webhook_id")
}

fn run_delete_resource(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
    segment: &str,
    label: &str,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut target_id = None;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => {}
            Ok(false) if !arg.starts_with('-') && target_id.is_none() => target_id = Some(arg),
            Ok(false) => {
                let _ = writeln!(
                    err,
                    "envs: unexpected argument {}\n{ADMIN_USAGE}",
                    arg.escape_debug()
                );
                return ExitCode::from(2);
            }
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(id) = target_id else {
        let _ = writeln!(err, "envs: missing <{label}>\n{ADMIN_USAGE}");
        return ExitCode::from(2);
    };
    if let Err(e) = parse_uuidv7_strict(&id) {
        let _ = writeln!(err, "envs: invalid {label} UUIDv7 ({e})\n{ADMIN_USAGE}");
        return ExitCode::from(2);
    }
    let Ok(ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v2/catalogs/{}/{segment}/{id}", ctx.catalog_id);
    let reply = match ctx.signed("DELETE", &path, "", &[]) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 200 {
        return report_http_err(&reply, err);
    }
    let _ = writeln!(out, "removed {label}: {id}");
    ExitCode::SUCCESS
}

fn run_audit(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut after_seq = 0u64;
    let mut limit = 100u32;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => {}
            Ok(false) if arg == "--after-seq" => match parse_u64_flag(args, "--after-seq") {
                Ok(v) => after_seq = v,
                Err(msg) => {
                    let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
                    return ExitCode::from(2);
                }
            },
            Ok(false) if arg == "--limit" => match parse_u32_flag(args, "--limit") {
                Ok(v) => limit = v,
                Err(msg) => {
                    let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
                    return ExitCode::from(2);
                }
            },
            Ok(false) => {
                let _ = writeln!(
                    err,
                    "envs: unexpected argument {}\n{ADMIN_USAGE}",
                    arg.escape_debug()
                );
                return ExitCode::from(2);
            }
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}\n{ADMIN_USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Ok(ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let path = format!("/v2/catalogs/{}/audit", ctx.catalog_id);
    let query = format!("after_seq={after_seq}&limit={limit}");
    let reply = match ctx.signed("GET", &path, &query, &[]) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 200 {
        return report_http_err(&reply, err);
    }
    let Ok(val) = serde_json::from_slice::<Value>(&reply.body) else {
        let _ = writeln!(err, "envs: malformed audit JSON from hub");
        return ExitCode::FAILURE;
    };
    let Some(entries) = val.get("entries").and_then(Value::as_array) else {
        let _ = writeln!(err, "envs: missing audit entries array");
        return ExitCode::FAILURE;
    };
    for item in entries {
        let seq = item.get("seq_id").and_then(Value::as_i64).unwrap_or(0);
        let ts = item.get("timestamp").and_then(Value::as_str).unwrap_or("-");
        let actor = item.get("actor_id").and_then(Value::as_str).unwrap_or("-");
        let action = item.get("action").and_then(Value::as_str).unwrap_or("-");
        let status = item.get("status").and_then(Value::as_u64).unwrap_or(0);
        let _ = writeln!(out, "{seq}\t{ts}\t{actor}\t{action}\t{status}");
    }
    ExitCode::SUCCESS
}
