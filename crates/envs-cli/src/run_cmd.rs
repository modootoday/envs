//! `envs run -- <cmd> [args...]`: resolves active secrets either locally or via `--oidc github`
//! (`broker-v1` ephemeral HPKE challenge-exchange), injects them into a child process environment,
//! and strips long-lived and OIDC minting credentials before `exec`.

use std::io::{BufRead, Write};
use std::process::{Command, ExitCode};

use envs_store::Unlock;
use zeroize::Zeroizing;

use crate::args::Env;
use crate::broker_client::{resolve_broker_origin, resolve_oidc_secrets};
use crate::catalog::{
    CommonOpts, consume_common_flag, current_timestamp, load_optional_profile, open_session,
    report_read_error, resolve_catalog_path, resolve_set_name, resolve_set_secrets,
    unlock_resolved_identity,
};

pub const USAGE: &str = "Usage: envs run [--set <set>] [--catalog <path>] [--identity <src>] [--force-plain] -- <command> [args...]\n       \
envs run --oidc github --catalog <uuid> --policy <uuid> --set <set> [--broker <url>] [--key <name>]... -- <command> [args...]\n";

#[derive(Debug, Default)]
struct Args {
    common: CommonOpts,
    oidc: Option<String>,
    broker: Option<String>,
    policy: Option<String>,
    keys: Vec<String>,
    command: Vec<String>,
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args::default();
    let mut saw_dash_dash = false;
    while let Some(arg) = args.next() {
        if arg == "--" {
            saw_dash_dash = true;
            parsed.command.extend(args);
            break;
        }
        if consume_common_flag(&arg, &mut args, &mut parsed.common)? {
            continue;
        }
        match arg.as_str() {
            "--oidc" => parsed.oidc = Some(next_arg(&mut args, "--oidc")?),
            "--broker" => parsed.broker = Some(next_arg(&mut args, "--broker")?),
            "--policy" => parsed.policy = Some(next_arg(&mut args, "--policy")?),
            "--key" => parsed.keys.push(next_arg(&mut args, "--key")?),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ => return Err("pass `--` before the command to execute".to_owned()),
        }
    }
    if !saw_dash_dash || parsed.command.is_empty() {
        return Err("missing command after `--`".to_owned());
    }
    if let Some(ref provider) = parsed.oidc {
        if provider != "github" {
            return Err(format!(
                "unsupported OIDC provider `{}` (supported: github)",
                provider.escape_debug()
            ));
        }
        if parsed.common.identity.is_some() || parsed.common.force_plain {
            return Err("--oidc cannot be combined with --identity or --force-plain".to_owned());
        }
        if parsed.common.catalog.is_none() || parsed.policy.is_none() || parsed.common.set.is_none()
        {
            return Err(
                "--oidc github requires --catalog <uuid>, --policy <uuid>, and --set <set>"
                    .to_owned(),
            );
        }
    } else if parsed.broker.is_some() || parsed.policy.is_some() || !parsed.keys.is_empty() {
        return Err("--broker, --policy, and --key require --oidc github".to_owned());
    }
    Ok(parsed)
}

pub fn run(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    _out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let pairs = if parsed.oidc.is_some() {
        let broker_origin = resolve_broker_origin(parsed.broker.as_deref(), env);
        let catalog_id = parsed.common.catalog.as_deref().unwrap_or_default();
        let policy_id = parsed.policy.as_deref().unwrap_or_default();
        let set_name = parsed.common.set.as_deref().unwrap_or_default();
        let raw_pairs = match resolve_oidc_secrets(
            env,
            &broker_origin,
            catalog_id,
            policy_id,
            set_name,
            &parsed.keys,
        ) {
            Ok(pairs) => pairs,
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::FAILURE;
            }
        };
        match validate_kv_pairs(raw_pairs, err) {
            Ok(validated) => validated,
            Err(code) => return code,
        }
    } else {
        let profile = match load_optional_profile(env, err) {
            Ok(p) => p,
            Err(code) => return code,
        };
        let key = match unlock_resolved_identity(&parsed.common, env, &profile, input, err) {
            Ok(k) => k,
            Err(code) => return code,
        };
        let catalog_path = resolve_catalog_path(parsed.common.catalog.as_deref(), env, &profile);
        let session = match open_session(&catalog_path, env, err) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
        let raw_entries = match session.keys(Unlock::Identity(key.identity())) {
            Ok(access) => {
                match resolve_set_secrets(&session, &access, &set_name, &current_timestamp()) {
                    Ok(entries) => entries,
                    Err(e) => return report_read_error(err, &e),
                }
            }
            Err(e) => return report_read_error(err, &e),
        };
        let validated = match validate_resolved_entries(raw_entries, err) {
            Ok(v) => v,
            Err(code) => return code,
        };
        drop(key);
        drop(session);
        validated
    };

    let mut cmd = Command::new(&parsed.command[0]);
    cmd.args(&parsed.command[1..]);
    for (k, v) in &pairs {
        cmd.env(k, v.as_str());
    }
    for sensitive in [
        "ENVS_KEK",
        "ENVS_IDENTITY",
        "ENVS_PASSPHRASE",
        "ENVS_RECOVERY_CODE",
        "ENVS_HUB_BEARER_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    ] {
        cmd.env_remove(sensitive);
    }
    match cmd.status() {
        Ok(status) => exit_code_from_status(status),
        Err(e) => {
            let _ = writeln!(err, "envs: failed to spawn command: {e}");
            ExitCode::FAILURE
        }
    }
}

fn validate_resolved_entries(
    raw_entries: Vec<crate::catalog::ResolvedSecret>,
    err: &mut impl Write,
) -> Result<Vec<(String, Zeroizing<String>)>, ExitCode> {
    let mut pairs = Vec::with_capacity(raw_entries.len());
    for (name, _, bytes) in raw_entries {
        let Ok(text) = std::str::from_utf8(bytes.as_slice()) else {
            let _ = writeln!(
                err,
                "envs: secret `{}` is not valid UTF-8",
                name.escape_debug()
            );
            return Err(ExitCode::FAILURE);
        };
        pairs.push((name, Zeroizing::new(text.to_owned())));
    }
    validate_kv_pairs(pairs, err)
}

fn validate_kv_pairs(
    raw_pairs: Vec<(String, Zeroizing<String>)>,
    err: &mut impl Write,
) -> Result<Vec<(String, Zeroizing<String>)>, ExitCode> {
    for (name, text) in &raw_pairs {
        if name.is_empty() || name.contains('\0') || name.contains('=') {
            let _ = writeln!(
                err,
                "envs: secret `{}` cannot be exported as an env var",
                name.escape_debug()
            );
            return Err(ExitCode::FAILURE);
        }
        if text.contains('\0') {
            let _ = writeln!(
                err,
                "envs: secret `{}` contains a NUL byte",
                name.escape_debug()
            );
            return Err(ExitCode::FAILURE);
        }
    }
    Ok(raw_pairs)
}

fn exit_code_from_status(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return ExitCode::from(u8::try_from(128 + sig).unwrap_or(1));
        }
    }
    ExitCode::FAILURE
}
