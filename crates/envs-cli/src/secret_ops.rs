//! Core catalog commands: `init`, `set`, `get`, `history`, and `rollback`.
//! Secret values are never accepted in argv and never written to output except by `get --raw`.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use envs_core::op::State;
use envs_core::rules::{valid_secret_name, valid_set_name, valid_time};
use envs_crypto::hex;
use envs_crypto::kdf::sha256;
use envs_store::read::{aliases, find};
use envs_store::{PutOptions, ReadError, Selector, Session, Unlock};

use crate::args::Env;
use crate::catalog::{
    CommonOpts, consume_common_flag, current_timestamp, load_optional_profile, open_session,
    open_trust_store, report_read_error, report_store_error, resolve_catalog_path,
    resolve_set_name, unlock_resolved_identity,
};
use crate::secret;

pub const INIT_USAGE: &str = "Usage: envs init [--catalog <path>] [--identity <src>] \
[--label <name>] [--set <name>] [--force-plain]\n";
pub const SET_USAGE: &str = "Usage: envs set <name> [--set <set>] [--label <k=v>]... \
[--expires-at <rfc3339>] [--catalog <path>] [--identity <src>] [--force-plain]\n";
pub const GET_USAGE: &str = "Usage: envs get <name> [--set <set>] [--version <n>] [--raw] \
[--catalog <path>] [--identity <src>] [--force-plain]\n";
pub const HISTORY_USAGE: &str = "Usage: envs history <name> [--set <set>] \
[--catalog <path>] [--identity <src>] [--force-plain]\n";
pub const ROLLBACK_USAGE: &str = "Usage: envs rollback <name> --version <n> [--set <set>] \
[--catalog <path>] [--identity <src>] [--force-plain]\n";

#[derive(Debug, Default)]
struct InitArgs {
    common: CommonOpts,
    label: Option<String>,
}

fn parse_init(mut args: impl Iterator<Item = String>) -> Result<InitArgs, String> {
    let mut out = InitArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--label" => out.label = Some(args.next().ok_or("--label needs a name")?),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    Ok(out)
}

pub fn run_init(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_init(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{INIT_USAGE}");
            return ExitCode::from(2);
        }
    };
    let profile = match load_optional_profile(env, err) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    if !valid_set_name(&set_name) {
        let _ = writeln!(err, "envs: invalid set name\n{INIT_USAGE}");
        return ExitCode::from(2);
    }
    let trust = match open_trust_store(env, err) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let key = match unlock_resolved_identity(&parsed.common, env, &profile, input, err) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let catalog_path = resolve_catalog_path(parsed.common.catalog.as_deref(), env, &profile);
    if let Err(code) = ensure_parent_dir(&catalog_path, err) {
        return code;
    }
    let label = parsed.label.as_deref().unwrap_or("owner");
    let mut session = match Session::create(&catalog_path, key.identity(), label, trust) {
        Ok(s) => s,
        Err(e) => return report_store_error(err, &e),
    };
    let fp = key.identity().fingerprint();
    if let Err(e) = session.set_create(key.identity(), &set_name, &[fp.as_str()]) {
        return report_store_error(err, &e);
    }
    let genesis = hex::lower(&session.state().genesis_hash);
    if writeln!(
        out,
        "Initialized catalog at \"{}\"\ngenesis {genesis}\nfingerprint {fp}\nset \"{}\"",
        catalog_path.display().to_string().escape_debug(),
        set_name.escape_debug()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn ensure_parent_dir(path: &Path, err: &mut impl Write) -> Result<(), ExitCode> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    match fs::symlink_metadata(parent) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            let _ = writeln!(err, "envs: catalog parent path is not a regular directory");
            Err(ExitCode::FAILURE)
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut db = DirBuilder::new();
            db.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                db.mode(0o700);
            }
            db.create(parent).map_err(|io_err| {
                let _ = writeln!(err, "envs: cannot create catalog directory: {io_err}");
                ExitCode::FAILURE
            })
        }
        Err(e) => {
            let _ = writeln!(err, "envs: cannot stat catalog parent directory: {e}");
            Err(ExitCode::FAILURE)
        }
    }
}

#[derive(Debug, Default)]
struct SetArgs {
    common: CommonOpts,
    name: Option<String>,
    labels: BTreeMap<String, String>,
    expires_at: Option<String>,
}

fn parse_set(mut args: impl Iterator<Item = String>) -> Result<SetArgs, String> {
    let mut out = SetArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--label" => {
                let raw = args.next().ok_or("--label needs <key=value>")?;
                let (k, v) = raw.split_once('=').ok_or("--label needs <key=value>")?;
                out.labels.insert(k.to_owned(), v.to_owned());
            }
            "--expires-at" => {
                out.expires_at = Some(args.next().ok_or("--expires-at needs an RFC3339 time")?);
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if out.name.is_none() => out.name = Some(arg),
            _ => {
                return Err(
                    "only the secret name is taken; pass the value via prompt or stdin".to_owned(),
                );
            }
        }
    }
    let Some(name) = &out.name else {
        return Err("missing secret name".to_owned());
    };
    if !valid_secret_name(name) {
        return Err("invalid secret name".to_owned());
    }
    if out.expires_at.as_deref().is_some_and(|t| !valid_time(t)) {
        return Err("invalid --expires-at timestamp".to_owned());
    }
    Ok(out)
}

pub fn run_set(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_set(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{SET_USAGE}");
            return ExitCode::from(2);
        }
    };
    let name = parsed.name.as_deref().unwrap_or_default();
    let profile = match load_optional_profile(env, err) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let key = match unlock_resolved_identity(&parsed.common, env, &profile, input, err) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let catalog_path = resolve_catalog_path(parsed.common.catalog.as_deref(), env, &profile);
    let mut session = match open_session(&catalog_path, env, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    let existing_aliases =
        match load_existing_aliases(&session, key.identity(), &set_name, name, err) {
            Ok(m) => m,
            Err(code) => return code,
        };

    let Some(value) = secret::read("Secret value: ", env.terminal, input, err) else {
        let _ = writeln!(err, "envs: no secret value was given");
        return ExitCode::from(2);
    };
    let opts = PutOptions {
        labels: parsed.labels,
        origin: None,
        expires_at: parsed.expires_at,
    };
    let number = match session.version_put(key.identity(), &set_name, name, value.as_bytes(), &opts)
    {
        Ok(n) => n,
        Err(e) => return report_store_error(err, &e),
    };
    let mut updated_aliases = existing_aliases;
    updated_aliases.insert("current".to_owned(), number);
    if let Err(e) = session.alias_set(key.identity(), &set_name, name, &updated_aliases) {
        return report_store_error(err, &e);
    }

    let digest = hex::lower(&sha256(value.as_bytes()));
    if writeln!(
        out,
        "Set \"{}\" in set \"{}\" version {number} sha256:{digest}",
        name.escape_debug(),
        set_name.escape_debug()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn load_existing_aliases(
    session: &Session,
    id: &envs_crypto::identity::Identity,
    set_name: &str,
    name: &str,
    err: &mut impl Write,
) -> Result<BTreeMap<String, u64>, ExitCode> {
    match session.keys(Unlock::Identity(id)) {
        Ok(access) => match find(session.state(), &access, set_name, name) {
            Ok((_, sec)) => {
                aliases(session.state(), &access, sec).map_err(|e| report_read_error(err, &e))
            }
            Err(ReadError::NoSuchSecret) => Ok(BTreeMap::new()),
            Err(e) => Err(report_read_error(err, &e)),
        },
        Err(e) => Err(report_read_error(err, &e)),
    }
}

#[derive(Debug, Default)]
struct GetArgs {
    common: CommonOpts,
    name: Option<String>,
    version: Option<u64>,
    raw: bool,
}

fn parse_get(mut args: impl Iterator<Item = String>) -> Result<GetArgs, String> {
    let mut out = GetArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--version" => out.version = Some(parse_version_arg(args.next())?),
            "--raw" => out.raw = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if out.name.is_none() => out.name = Some(arg),
            _ => return Err("only one secret name is taken".to_owned()),
        }
    }
    if out.name.is_none() {
        return Err("missing secret name".to_owned());
    }
    Ok(out)
}

pub fn run_get(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_get(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{GET_USAGE}");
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
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    let name = parsed.name.as_deref().unwrap_or_default();
    let selector = parsed.version.map_or(Selector::Current, Selector::Number);
    let secret_val = match session.read(
        Unlock::Identity(key.identity()),
        &set_name,
        name,
        selector,
        &current_timestamp(),
    ) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };

    if parsed.raw {
        if out.write_all(secret_val.payload.value.as_slice()).is_err() {
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let digest = hex::lower(&sha256(secret_val.payload.value.as_slice()));
    if writeln!(
        out,
        "secret \"{}\" set \"{}\" version {} sha256:{digest} bytes {}",
        name.escape_debug(),
        set_name.escape_debug(),
        secret_val.number,
        secret_val.payload.value.len()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    for (k, v) in &secret_val.payload.labels {
        if writeln!(out, "  label {}={}", k.escape_debug(), v.escape_debug()).is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

#[derive(Debug, Default)]
struct HistoryArgs {
    common: CommonOpts,
    name: Option<String>,
}

fn parse_history(mut args: impl Iterator<Item = String>) -> Result<HistoryArgs, String> {
    let mut out = HistoryArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option {}", arg.escape_debug()));
        }
        if out.name.is_none() {
            out.name = Some(arg);
        } else {
            return Err("only one secret name is taken".to_owned());
        }
    }
    if out.name.is_none() {
        return Err("missing secret name".to_owned());
    }
    Ok(out)
}

pub fn run_history(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_history(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{HISTORY_USAGE}");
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
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    let name = parsed.name.as_deref().unwrap_or_default();
    let (secret_rec, alias_map) = match session.keys(Unlock::Identity(key.identity())) {
        Ok(access) => {
            let (_, rec) = match find(session.state(), &access, &set_name, name) {
                Ok(found) => found,
                Err(e) => return report_read_error(err, &e),
            };
            let map = match aliases(session.state(), &access, rec) {
                Ok(a) => a,
                Err(e) => return report_read_error(err, &e),
            };
            (rec, map)
        }
        Err(e) => return report_read_error(err, &e),
    };
    let mut by_ver: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    for (alias, ver) in &alias_map {
        by_ver.entry(*ver).or_default().push(alias.as_str());
    }
    if writeln!(
        out,
        "History for \"{}\" in set \"{}\":",
        name.escape_debug(),
        set_name.escape_debug()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    for v in &secret_rec.versions {
        let state_label = match v.state {
            State::Enabled => "enabled",
            State::Disabled => "disabled",
            State::DestroyScheduled => "destroy_scheduled",
            State::Destroyed => "destroyed",
        };
        let alias_note = by_ver
            .get(&v.number)
            .map(|list| format!(" aliases={}", list.join(",")))
            .unwrap_or_default();
        let exp_note = v
            .expires_at
            .as_deref()
            .map(|t| format!(" expires={t}"))
            .unwrap_or_default();
        if writeln!(
            out,
            "  v{}  {state_label}  epoch={}  bytes={}{alias_note}{exp_note}",
            v.number, v.epoch, v.payload_len
        )
        .is_err()
        {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

#[derive(Debug, Default)]
struct RollbackArgs {
    common: CommonOpts,
    name: Option<String>,
    version: Option<u64>,
}

fn parse_rollback(mut args: impl Iterator<Item = String>) -> Result<RollbackArgs, String> {
    let mut out = RollbackArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--version" => out.version = Some(parse_version_arg(args.next())?),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if out.name.is_none() => out.name = Some(arg),
            _ => return Err("only one secret name is taken".to_owned()),
        }
    }
    if out.name.is_none() {
        return Err("missing secret name".to_owned());
    }
    if out.version.is_none() {
        return Err("--version <n> is required".to_owned());
    }
    Ok(out)
}

pub fn run_rollback(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_rollback(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{ROLLBACK_USAGE}");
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
    let mut session = match open_session(&catalog_path, env, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    let name = parsed.name.as_deref().unwrap_or_default();
    let target_ver = parsed.version.unwrap_or_default();
    let mut alias_map =
        match load_rollback_aliases(&session, key.identity(), &set_name, name, target_ver, err) {
            Ok(m) => m,
            Err(code) => return code,
        };
    alias_map.insert("current".to_owned(), target_ver);
    if let Err(e) = session.alias_set(key.identity(), &set_name, name, &alias_map) {
        return report_store_error(err, &e);
    }
    if writeln!(
        out,
        "Rolled back \"{}\" in set \"{}\" to version {target_ver}",
        name.escape_debug(),
        set_name.escape_debug()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn load_rollback_aliases(
    session: &Session,
    id: &envs_crypto::identity::Identity,
    set_name: &str,
    name: &str,
    target_ver: u64,
    err: &mut impl Write,
) -> Result<BTreeMap<String, u64>, ExitCode> {
    match session.keys(Unlock::Identity(id)) {
        Ok(access) => {
            let (_, secret_rec) = find(session.state(), &access, set_name, name)
                .map_err(|e| report_read_error(err, &e))?;
            let Some(ver) = secret_rec.version(target_ver) else {
                let _ = writeln!(err, "envs: version {target_ver} does not exist");
                return Err(ExitCode::FAILURE);
            };
            if ver.state != State::Enabled {
                let _ = writeln!(
                    err,
                    "envs: cannot roll back to version {target_ver} because it is not enabled"
                );
                return Err(ExitCode::FAILURE);
            }
            aliases(session.state(), &access, secret_rec).map_err(|e| report_read_error(err, &e))
        }
        Err(e) => Err(report_read_error(err, &e)),
    }
}

fn parse_version_arg(next: Option<String>) -> Result<u64, String> {
    let raw = next.ok_or("--version needs a positive integer")?;
    let num: u64 = raw
        .parse()
        .map_err(|_| "--version must be a positive integer".to_owned())?;
    if num == 0 {
        return Err("--version must be at least 1".to_owned());
    }
    Ok(num)
}
