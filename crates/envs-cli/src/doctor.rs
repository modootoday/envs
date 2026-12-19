//! `envs doctor`: inspects state dir, profile, catalog trust/replay, blobs, and push ledger.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use envs_store::{PushLedger, Session, TrustStore};

use crate::args::Env;
use crate::catalog::{
    CommonOpts, Profile, consume_common_flag, load_profile, open_to_others, resolve_catalog_path,
    same_regular_file,
};
use crate::state::StateDir;

pub const USAGE: &str = "Usage: envs doctor [--catalog <path>]\n";

fn parse(mut args: impl Iterator<Item = String>) -> Result<CommonOpts, String> {
    let mut common = CommonOpts::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut common)? {
            if common.identity.is_some() || common.set.is_some() || common.force_plain {
                return Err("doctor only accepts --catalog <path>".to_owned());
            }
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option {}", arg.escape_debug()));
        }
        return Err(format!("unexpected argument {}", arg.escape_debug()));
    }
    Ok(common)
}

pub fn run(
    args: impl Iterator<Item = String>,
    env: &Env,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut failed = false;
    let state_path = check_state_dir(env, out, &mut failed);
    let profile = match state_path {
        Some(dir) => check_profile(dir, out, &mut failed),
        None => Profile::default(),
    };

    let catalog_path = resolve_catalog_path(parsed.catalog.as_deref(), env, &profile);
    check_catalog(&catalog_path, state_path, out, &mut failed);
    if let Some(dir) = state_path {
        check_push_ledger(dir, out, &mut failed);
    }

    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn check_state_dir<'e>(env: &'e Env, out: &mut impl Write, failed: &mut bool) -> Option<&'e Path> {
    match &env.state_dir {
        StateDir::Found(dir) => match fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                let _ = writeln!(out, "FAIL  state_dir  not a regular directory");
                *failed = true;
                None
            }
            Ok(meta) if open_to_others(&meta) => {
                let _ = writeln!(out, "FAIL  state_dir  open to group or other");
                *failed = true;
                None
            }
            Ok(_) => {
                let _ = writeln!(
                    out,
                    "OK    state_dir  \"{}\"",
                    dir.display().to_string().escape_debug()
                );
                Some(dir)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _ = writeln!(out, "WARN  state_dir  not initialized yet");
                None
            }
            Err(e) => {
                let _ = writeln!(out, "FAIL  state_dir  {e}");
                *failed = true;
                None
            }
        },
        StateDir::Relative => {
            let _ = writeln!(out, "FAIL  state_dir  ENVS_STATE_DIR is relative");
            *failed = true;
            None
        }
        StateDir::Unset => {
            let _ = writeln!(out, "FAIL  state_dir  ENVS_STATE_DIR is unset");
            *failed = true;
            None
        }
    }
}

fn check_profile(state_dir: &Path, out: &mut impl Write, failed: &mut bool) -> Profile {
    let profile_path = state_dir.join("profile");
    if matches!(fs::symlink_metadata(&profile_path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        let _ = writeln!(out, "OK    profile    none configured");
        return Profile::default();
    }
    match load_profile(state_dir) {
        Ok(p) => {
            let _ = writeln!(out, "OK    profile    mode private");
            p
        }
        Err(e) => {
            let _ = writeln!(out, "FAIL  profile    {e}");
            *failed = true;
            Profile::default()
        }
    }
}

fn check_catalog(
    catalog_path: &Path,
    state_dir: Option<&Path>,
    out: &mut impl Write,
    failed: &mut bool,
) {
    let before = match fs::symlink_metadata(catalog_path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            let _ = writeln!(out, "FAIL  catalog    not a regular file");
            *failed = true;
            return;
        }
        Ok(m) if open_to_others(&m) => {
            let _ = writeln!(out, "FAIL  catalog    open to group or other");
            *failed = true;
            return;
        }
        Ok(m) => m,
        Err(e) => {
            let _ = writeln!(out, "FAIL  catalog    {e}");
            *failed = true;
            return;
        }
    };
    let Some(dir) = state_dir else {
        return;
    };
    let trust_path = dir.join("trust");
    match fs::symlink_metadata(&trust_path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            let _ = writeln!(out, "FAIL  trust      not a regular directory");
            *failed = true;
            return;
        }
        Ok(m) if open_to_others(&m) => {
            let _ = writeln!(out, "FAIL  trust      open to group or other");
            *failed = true;
            return;
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = writeln!(out, "FAIL  trust      trust store not initialized");
            *failed = true;
            return;
        }
        Err(e) => {
            let _ = writeln!(out, "FAIL  trust      {e}");
            *failed = true;
            return;
        }
    }
    let Ok(trust) = TrustStore::new(&trust_path) else {
        let _ = writeln!(out, "FAIL  trust      cannot open trust store");
        *failed = true;
        return;
    };
    match Session::open(catalog_path, trust, None) {
        Ok(session) => {
            if !verify_catalog_unchanged(catalog_path, &before) {
                let _ = writeln!(
                    out,
                    "FAIL  catalog    changed or became open while verifying"
                );
                *failed = true;
                return;
            }
            let _ = writeln!(
                out,
                "OK    catalog    seq={} sets={} secrets={}",
                session.state().head_seq(),
                session.state().sets.len(),
                session.state().secrets.len()
            );
            check_blobs(&session, out, failed);
        }
        Err(e) => {
            let _ = writeln!(out, "FAIL  catalog    {e}");
            *failed = true;
        }
    }
}

fn verify_catalog_unchanged(catalog_path: &Path, expected: &fs::Metadata) -> bool {
    let Ok(file) = File::open(catalog_path) else {
        return false;
    };
    let Ok(fmeta) = file.metadata() else {
        return false;
    };
    let Ok(after) = fs::symlink_metadata(catalog_path) else {
        return false;
    };
    !after.file_type().is_symlink()
        && !open_to_others(&after)
        && same_regular_file(expected, &fmeta)
        && same_regular_file(&after, &fmeta)
}

fn check_blobs(session: &Session, out: &mut impl Write, failed: &mut bool) {
    match session.missing_blobs() {
        Ok(missing) if missing.is_empty() => {
            let _ = writeln!(out, "OK    blobs      0 missing");
        }
        Ok(missing) => {
            let _ = writeln!(out, "FAIL  blobs      {} missing", missing.len());
            *failed = true;
        }
        Err(e) => {
            let _ = writeln!(out, "FAIL  blobs      {e}");
            *failed = true;
        }
    }
    match session.unreferenced_blobs() {
        Ok(unref) => {
            let status = if unref.is_empty() { "OK  " } else { "WARN" };
            let _ = writeln!(out, "{status}  unref      {} unreferenced", unref.len());
        }
        Err(e) => {
            let _ = writeln!(out, "FAIL  unref      {e}");
            *failed = true;
        }
    }
}

fn check_push_ledger(state_dir: &Path, out: &mut impl Write, failed: &mut bool) {
    let ledger_path = state_dir.join("push-ledger.sqlite");
    if matches!(fs::symlink_metadata(&ledger_path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        let _ = writeln!(out, "OK    ledger     not initialized yet");
        return;
    }
    match PushLedger::open(&ledger_path) {
        Ok(_) => {
            let _ = writeln!(out, "OK    ledger     verified");
        }
        Err(e) => {
            let _ = writeln!(out, "FAIL  ledger     {e}");
            *failed = true;
        }
    }
}
