//! `envs login`: verifies an identity and saves non-secret default pointers under
//! `$ENVS_STATE_DIR/profile` (or removes them with `--logout`).

use std::io::{BufRead, Write};
use std::process::ExitCode;

use envs_core::rules::valid_set_name;

use crate::args::Env;
use crate::catalog::{
    CommonOpts, Profile, consume_common_flag, remove_profile, resolve_identity_source,
    save_profile, state_dir_path,
};
use crate::identity;

pub const USAGE: &str = "Usage: envs login --identity <file|keychain:...> [--catalog <path>] [--set <name>] [--force-plain]\n       \
envs login --logout\n\n\
Saves non-secret profile defaults (identity source, catalog path, default set) at mode 0600\n\
under $ENVS_STATE_DIR/profile.\n";

#[derive(Debug, Default)]
struct Args {
    common: CommonOpts,
    logout: bool,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut parsed.common)? {
            continue;
        }
        match arg.as_str() {
            "--logout" => parsed.logout = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => {
                return Err(format!("unexpected argument {}", other.escape_debug()));
            }
        }
    }
    if parsed.logout
        && (parsed.common.identity.is_some()
            || parsed.common.catalog.is_some()
            || parsed.common.set.is_some()
            || parsed.common.force_plain)
    {
        return Err("--logout cannot be combined with profile flags".to_owned());
    }
    Ok(parsed)
}

pub fn run(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if let Some(set) = parsed.common.set.as_deref()
        && !valid_set_name(set)
    {
        let _ = writeln!(err, "envs: invalid --set name\n{USAGE}");
        return ExitCode::from(2);
    }
    let state_dir = match state_dir_path(env, err) {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if parsed.logout {
        return match remove_profile(state_dir) {
            Ok(true) => {
                let _ = writeln!(out, "Removed login profile");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                let _ = writeln!(out, "No login profile present");
                ExitCode::SUCCESS
            }
            Err(e) => {
                let _ = writeln!(err, "envs: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let empty = Profile::default();
    let Some(id_src) = resolve_identity_source(parsed.common.identity.as_deref(), env, &empty)
    else {
        let _ = writeln!(err, "envs: login requires --identity <file|keychain:...>");
        return ExitCode::from(2);
    };
    let key = match identity::unlock(&id_src, parsed.common.force_plain, env, input, err) {
        Ok(k) => k,
        Err(code) => return code,
    };

    let catalog = parsed
        .common
        .catalog
        .or_else(|| env.catalog.as_deref().map(str::to_owned));
    let profile = Profile {
        identity: Some(id_src),
        catalog,
        set: parsed.common.set,
    };
    match save_profile(state_dir, &profile) {
        Ok(path) => {
            if writeln!(
                out,
                "Saved login profile at \"{}\"\nfingerprint {}",
                path.display().to_string().escape_debug(),
                key.identity().fingerprint()
            )
            .is_err()
            {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            ExitCode::FAILURE
        }
    }
}
