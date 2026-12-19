//! `envs run -- <cmd> [args...]`: resolves active secrets in a set with `name_mac`
//! verification, injects them into a child process environment, and strips `ENVS_KEK`.

use std::io::{BufRead, Write};
use std::process::{Command, ExitCode};

use zeroize::Zeroizing;

use crate::args::Env;
use crate::catalog::{
    CommonOpts, ResolvedSecret, consume_common_flag, current_timestamp, load_optional_profile,
    open_catalog_access, open_session, resolve_catalog_path, resolve_set_name, resolve_set_secrets,
    unlock_resolved_identity,
};

pub const USAGE: &str = "Usage: envs run [--set <set>] [--catalog <path>] [--identity <src>] \
[--force-plain] -- <command> [args...]\n";

#[derive(Debug, Default)]
struct Args {
    common: CommonOpts,
    command: Vec<String>,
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
        if arg.starts_with('-') {
            return Err(format!("unknown option {}", arg.escape_debug()));
        }
        return Err("pass `--` before the command to execute".to_owned());
    }
    if !saw_dash_dash || parsed.command.is_empty() {
        return Err("missing command after `--`".to_owned());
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
    let pairs = {
        let keys = match open_catalog_access(&session, key.identity(), err) {
            Ok(k) => k,
            Err(code) => return code,
        };
        let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
        let raw_entries =
            match resolve_set_secrets(&session, &keys, &set_name, &current_timestamp()) {
                Ok(entries) => entries,
                Err(e) => {
                    let _ = writeln!(err, "envs: {e}");
                    return ExitCode::FAILURE;
                }
            };
        match validate_env_pairs(raw_entries, err) {
            Ok(validated) => validated,
            Err(code) => return code,
        }
    };
    drop(key);
    drop(session);

    let mut cmd = Command::new(&parsed.command[0]);
    cmd.args(&parsed.command[1..]);
    for (k, v) in &pairs {
        cmd.env(k, v.as_str());
    }
    cmd.env_remove("ENVS_KEK");
    match cmd.status() {
        Ok(status) => exit_code_from_status(status),
        Err(e) => {
            let _ = writeln!(err, "envs: failed to spawn command: {e}");
            ExitCode::FAILURE
        }
    }
}

fn validate_env_pairs(
    raw_entries: Vec<ResolvedSecret>,
    err: &mut impl Write,
) -> Result<Vec<(String, Zeroizing<String>)>, ExitCode> {
    let mut out = Vec::with_capacity(raw_entries.len());
    for (name, _, bytes) in raw_entries {
        if name.contains('\0') || name.contains('=') {
            let _ = writeln!(
                err,
                "envs: secret `{}` cannot be exported as an env var",
                name.escape_debug()
            );
            return Err(ExitCode::FAILURE);
        }
        let Ok(text) = std::str::from_utf8(bytes.as_slice()) else {
            let _ = writeln!(
                err,
                "envs: secret `{}` is not valid UTF-8",
                name.escape_debug()
            );
            return Err(ExitCode::FAILURE);
        };
        if text.contains('\0') {
            let _ = writeln!(
                err,
                "envs: secret `{}` contains a NUL byte",
                name.escape_debug()
            );
            return Err(ExitCode::FAILURE);
        }
        out.push((name, Zeroizing::new(text.to_owned())));
    }
    Ok(out)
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
