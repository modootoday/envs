//! File ingestion and lossless local export commands: `load` and `export`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, Read as _, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use envs_core::rules::valid_secret_name;
use envs_crypto::hex;
use envs_crypto::kdf::sha256;
use envs_ingest::Dialect;
use envs_ingest::profile::{Inputs, Kind, Profile, ReadError as TreeReadError, Tree};
use envs_lua::{
    BuiltinConnector, HostContext, LocalDiffKind, LocalExportPlan, LuaValue, Sandbox,
    SandboxConfig, SecretEntry, SecretStore, apply_local_export,
};
use envs_store::{PushLedgerEntry, PutOptions, Unlock};
use zeroize::Zeroizing;

use crate::args::Env;
use crate::catalog::{
    CommonOpts, Profile as CliProfile, consume_common_flag, current_timestamp,
    load_optional_profile, load_secret_aliases, open_push_ledger, open_session, report_read_error,
    report_store_error, resolve_catalog_path, resolve_set_name, resolve_set_secrets_with_digests,
    same_regular_file, unlock_resolved_identity,
};

const MAX_LOAD_BYTES: usize = 4 * 1024 * 1024;

pub const LOAD_USAGE: &str = "Usage: envs load --from <file> [--dialect <name>] [--set <set>] [--dry-run] [common]\n       \
envs load --profile <name> [--dir <root>] [--target <name>] [--set <set>] [--dry-run] [common]\n";

pub const EXPORT_USAGE: &str = "Usage: envs export [--format dotenv|env-d|dev-vars|compose|systemd] \
[--to <rel-path>] [--dir <root>] [--scope <scope>] [--set <set>] [--dry-run] [common]\n";

#[derive(Debug, Default)]
struct LoadArgs {
    common: CommonOpts,
    from: Option<String>,
    dialect: Option<String>,
    profile: Option<String>,
    dir: Option<String>,
    target: Option<String>,
    dry_run: bool,
}

#[derive(Debug, Default)]
struct ExportArgs {
    common: CommonOpts,
    format: Option<String>,
    to: Option<String>,
    dir: Option<String>,
    scope: Option<String>,
    dry_run: bool,
}

fn parse_load(mut args: impl Iterator<Item = String>) -> Result<LoadArgs, String> {
    let mut out = LoadArgs::default();
    while let Some(arg) = args.next() {
        if arg == "--set" && out.common.set.is_some() {
            return Err("duplicate --set option".to_owned());
        }
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--from" => set_once(
                &mut out.from,
                &mut args,
                "--from needs a file path",
                "--from",
            )?,
            "--dialect" => set_once(
                &mut out.dialect,
                &mut args,
                "--dialect needs a dialect name",
                "--dialect",
            )?,
            "--profile" => set_once(
                &mut out.profile,
                &mut args,
                "--profile needs a profile name",
                "--profile",
            )?,
            "--dir" => set_once(
                &mut out.dir,
                &mut args,
                "--dir needs a directory path",
                "--dir",
            )?,
            "--target" => set_once(
                &mut out.target,
                &mut args,
                "--target needs a target name",
                "--target",
            )?,
            "--dry-run" => out.dry_run = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    validate_load_args(&out)?;
    Ok(out)
}

fn validate_load_args(args: &LoadArgs) -> Result<(), String> {
    match (args.from.as_deref(), args.profile.as_deref()) {
        (Some(_), Some(_)) => return Err("choose either --from or --profile, not both".to_owned()),
        (None, None) => return Err("specify either --from <file> or --profile <name>".to_owned()),
        (Some(_), None) if args.dir.is_some() || args.target.is_some() => {
            return Err("--dir and --target apply only with --profile".to_owned());
        }
        (None, Some(_)) if args.dialect.is_some() => {
            return Err("--dialect applies only with --from".to_owned());
        }
        _ => {}
    }
    if let Some(d) = args.dialect.as_deref()
        && Dialect::from_name(d).is_none()
    {
        return Err(format!("unknown dialect {}", d.escape_debug()));
    }
    if let Some(p) = args.profile.as_deref()
        && Profile::builtin(p).is_none()
    {
        return Err(format!("unknown layout profile {}", p.escape_debug()));
    }
    Ok(())
}

fn parse_export(mut args: impl Iterator<Item = String>) -> Result<ExportArgs, String> {
    let mut out = ExportArgs::default();
    while let Some(arg) = args.next() {
        if arg == "--set" && out.common.set.is_some() {
            return Err("duplicate --set option".to_owned());
        }
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--format" => set_once(
                &mut out.format,
                &mut args,
                "--format needs dotenv, env-d, dev-vars, compose, or systemd",
                "--format",
            )?,
            "--to" => set_once(&mut out.to, &mut args, "--to needs a relative path", "--to")?,
            "--dir" => set_once(
                &mut out.dir,
                &mut args,
                "--dir needs a directory path",
                "--dir",
            )?,
            "--scope" => set_once(
                &mut out.scope,
                &mut args,
                "--scope needs a scope name",
                "--scope",
            )?,
            "--dry-run" => out.dry_run = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    Ok(out)
}

pub fn run_load(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_load(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{LOAD_USAGE}");
            return ExitCode::from(2);
        }
    };
    let entries = match extract_load_entries(&parsed, err) {
        Ok(items) => items,
        Err(code) => return code,
    };
    for (k, _) in &entries {
        if !valid_secret_name(k) {
            let _ = writeln!(err, "envs: invalid secret name {}", k.escape_debug());
            return ExitCode::from(2);
        }
    }
    if parsed.dry_run {
        return print_load_dry_run(&entries, out);
    }
    write_loaded_entries(&parsed.common, &entries, env, input, out, err)
}

fn extract_load_entries(
    parsed: &LoadArgs,
    err: &mut impl Write,
) -> Result<Vec<(String, Zeroizing<String>)>, ExitCode> {
    if let Some(path) = parsed.from.as_deref() {
        let dialect = parsed
            .dialect
            .as_deref()
            .and_then(Dialect::from_name)
            .unwrap_or(Dialect::Dotenv16);
        return read_dialect_entries(Path::new(path), dialect, err);
    }
    let profile_name = parsed.profile.as_deref().unwrap_or_default();
    let Some(profile) = Profile::builtin(profile_name) else {
        let _ = writeln!(err, "envs: unknown layout profile");
        return Err(ExitCode::from(2));
    };
    let dir = parsed.dir.as_deref().unwrap_or(".");
    read_profile_entries(profile, Path::new(dir), parsed.target.as_deref(), err)
}

fn read_dialect_entries(
    path: &Path,
    dialect: Dialect,
    err: &mut impl Write,
) -> Result<Vec<(String, Zeroizing<String>)>, ExitCode> {
    let bytes = read_regular_bounded(path).map_err(|msg| {
        let _ = writeln!(err, "envs: {msg}");
        ExitCode::FAILURE
    })?;
    let doc = dialect.parse(&bytes).map_err(|e| {
        let _ = writeln!(err, "envs: failed to parse input: {e}");
        ExitCode::FAILURE
    })?;
    Ok(doc
        .resolved()
        .into_iter()
        .map(|e| (e.key().to_owned(), e.value().clone()))
        .collect())
}

fn read_profile_entries(
    profile: &'static Profile<'static>,
    dir: &Path,
    target_name: Option<&str>,
    err: &mut impl Write,
) -> Result<Vec<(String, Zeroizing<String>)>, ExitCode> {
    let tree = DiskTree::open(dir).map_err(|msg| {
        let _ = writeln!(err, "envs: {msg}");
        ExitCode::FAILURE
    })?;
    let no_env = |_: &str| None;
    let plan = profile.plan(&tree, &Inputs::default(), &no_env);
    let merged = plan.merge(&tree, &Inputs::default(), &no_env);
    let target = if let Some(name) = target_name {
        let Some(t) = merged.target(name) else {
            let _ = writeln!(
                err,
                "envs: target {} not found in profile",
                name.escape_debug()
            );
            return Err(ExitCode::from(2));
        };
        t
    } else {
        let Some(t) = merged.targets.first() else {
            let _ = writeln!(err, "envs: profile produced no targets");
            return Err(ExitCode::FAILURE);
        };
        t
    };
    if let Some(code) = target.refused {
        let _ = writeln!(
            err,
            "envs: layout target {} refused: {}",
            target.name,
            code.name()
        );
        return Err(ExitCode::FAILURE);
    }
    Ok(target
        .values
        .iter()
        .map(|v| (v.key.clone(), v.value.clone()))
        .collect())
}

fn print_load_dry_run(entries: &[(String, Zeroizing<String>)], out: &mut impl Write) -> ExitCode {
    if writeln!(
        out,
        "dry-run: {} secrets parsed (nothing written)",
        entries.len()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    for (name, val) in entries {
        let digest = hex::lower(&sha256(val.as_bytes()));
        if writeln!(out, "  {} sha256:{digest}", name.escape_debug()).is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn write_loaded_entries(
    common: &CommonOpts,
    entries: &[(String, Zeroizing<String>)],
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let profile = match load_optional_profile(env, err) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let key = match unlock_resolved_identity(common, env, &profile, input, err) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let catalog_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let mut session = match open_session(&catalog_path, env, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let set_name = resolve_set_name(common.set.as_deref(), &profile);
    let mut results = Vec::with_capacity(entries.len());
    for (name, value) in entries {
        let mut updated_aliases =
            match load_secret_aliases(&session, key.identity(), &set_name, name, err) {
                Ok(m) => m,
                Err(code) => return code,
            };
        let opts = PutOptions::default();
        let num =
            match session.version_put(key.identity(), &set_name, name, value.as_bytes(), &opts) {
                Ok(n) => n,
                Err(e) => return report_store_error(err, &e),
            };
        updated_aliases.insert("current".to_owned(), num);
        if let Err(e) = session.alias_set(key.identity(), &set_name, name, &updated_aliases) {
            return report_store_error(err, &e);
        }
        results.push((name.as_str(), num, hex::lower(&sha256(value.as_bytes()))));
    }
    print_load_written(&results, &set_name, out)
}

fn print_load_written(
    results: &[(&str, u64, String)],
    set_name: &str,
    out: &mut impl Write,
) -> ExitCode {
    if writeln!(
        out,
        "loaded {} secrets into set \"{}\"",
        results.len(),
        set_name.escape_debug()
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    for (name, num, digest) in results {
        if writeln!(
            out,
            "  {} version={num} sha256:{digest}",
            name.escape_debug()
        )
        .is_err()
        {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

pub fn run_export(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_export(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{EXPORT_USAGE}");
            return ExitCode::from(2);
        }
    };
    let (session, key, profile) = match open_set_context(&parsed.common, env, input, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let set_name = resolve_set_name(parsed.common.set.as_deref(), &profile);
    let mut params = BTreeMap::new();
    params.insert(
        "format".to_owned(),
        LuaValue::String(parsed.format.unwrap_or_else(|| "dotenv".to_owned())),
    );
    let scope = parsed.scope.unwrap_or_else(|| set_name.clone());
    params.insert("scope".to_owned(), LuaValue::String(scope));
    if let Some(to) = parsed.to {
        params.insert("target_path".to_owned(), LuaValue::String(to));
    }
    params.insert("dry_run".to_owned(), LuaValue::Bool(parsed.dry_run));
    let dir = parsed.dir.unwrap_or_else(|| ".".to_owned());
    run_local_export_plan(
        &session,
        &key,
        &set_name,
        Path::new(&dir),
        params,
        env,
        out,
        err,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_local_export_plan(
    session: &envs_store::Session,
    key: &envs_crypto::provider::IdentityKey,
    set_name: &str,
    dir: &Path,
    params: BTreeMap<String, LuaValue>,
    env: &Env,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let (store, meta) = match build_secret_store(session, key, set_name, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let ctx = HostContext::new()
        .with_secrets(store.clone())
        .with_params(params);
    let outcome = match Sandbox::new(SandboxConfig::default())
        .and_then(|vm| vm.eval_with_host(&BuiltinConnector::Local.source(), &ctx))
    {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };
    let plan = match LocalExportPlan::from_lua_value(&outcome.value) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };
    let report = match apply_local_export(dir, &plan, &store) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !plan.dry_run
        && !plan.entries.is_empty()
        && let Err(code) = record_local_push(&plan, &meta, env, err)
    {
        return code;
    }
    print_local_export_report(&report, out)
}

fn record_local_push(
    plan: &LocalExportPlan,
    meta: &HashMap<String, (u64, String)>,
    env: &Env,
    err: &mut impl Write,
) -> Result<(), ExitCode> {
    let mut ledger = open_push_ledger(env, err)?;
    let connector = BuiltinConnector::Local;
    let conn_digest = format!("sha256:{}", hex::lower(connector.digest().as_bytes()));
    let target_id = format!("local:{}", plan.target_path);
    let ts = current_timestamp();
    let mut rows = Vec::with_capacity(plan.entries.len());
    for entry in &plan.entries {
        let Some((ver, kdigest)) = meta.get(&entry.name) else {
            continue;
        };
        rows.push(PushLedgerEntry {
            target_id: target_id.clone(),
            connector_name: connector.name().to_owned(),
            connector_digest: conn_digest.clone(),
            scope: plan.scope.clone(),
            secret_name: entry.name.clone(),
            version_id: *ver,
            keyed_digest: kdigest.clone(),
            pushed_at: ts.clone(),
        });
    }
    ledger
        .record_push(&rows)
        .map_err(|e| report_store_error(err, &e))
}

fn print_local_export_report(
    report: &envs_lua::LocalExportReport,
    out: &mut impl Write,
) -> ExitCode {
    let (mut added, mut updated, mut unchanged) = (0usize, 0usize, 0usize);
    for d in &report.diffs {
        match d.kind {
            LocalDiffKind::Added => added += 1,
            LocalDiffKind::Updated => updated += 1,
            LocalDiffKind::Unchanged => unchanged += 1,
        }
    }
    if writeln!(
        out,
        "exported \"{}\" dialect={} dry_run={} changed={} before={} after={} added={added} updated={updated} unchanged={unchanged}",
        report.target_path.escape_debug(),
        report.dialect.name(),
        report.dry_run,
        report.changed,
        report.before_digest,
        report.after_digest
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub(crate) fn open_set_context(
    common: &CommonOpts,
    env: &Env,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<
    (
        envs_store::Session,
        envs_crypto::provider::IdentityKey,
        CliProfile,
    ),
    ExitCode,
> {
    let profile = load_optional_profile(env, err)?;
    let key = unlock_resolved_identity(common, env, &profile, input, err)?;
    let catalog_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let session = open_session(&catalog_path, env, err)?;
    Ok((session, key, profile))
}

pub(crate) type SecretMetaMap = HashMap<String, (u64, String)>;

pub(crate) fn build_secret_store(
    session: &envs_store::Session,
    key: &envs_crypto::provider::IdentityKey,
    set_name: &str,
    err: &mut impl Write,
) -> Result<(SecretStore, SecretMetaMap), ExitCode> {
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
    let mut store = SecretStore::new();
    let mut meta = HashMap::with_capacity(resolved.len());
    for (name, version, value, keyed_digest) in resolved {
        let entry = match SecretEntry::new(
            name.clone(),
            version,
            keyed_digest.clone(),
            value.as_slice(),
        ) {
            Ok(e) => e,
            Err(e) => {
                let _ = writeln!(err, "envs: {e}");
                return Err(ExitCode::FAILURE);
            }
        };
        if let Err(e) = store.insert(entry) {
            let _ = writeln!(err, "envs: {e}");
            return Err(ExitCode::FAILURE);
        }
        meta.insert(name, (version, keyed_digest));
    }
    Ok((store, meta))
}

struct DiskTree {
    root: PathBuf,
}

impl DiskTree {
    fn open(dir: &Path) -> Result<Self, String> {
        let canon = fs::canonicalize(dir).map_err(|e| format!("cannot resolve dir: {e}"))?;
        let meta = fs::metadata(&canon).map_err(|e| format!("cannot stat dir: {e}"))?;
        if !meta.is_dir() {
            return Err("dir path is not a directory".to_owned());
        }
        Ok(Self { root: canon })
    }

    fn resolve_contained(&self, rel: &str) -> Option<PathBuf> {
        if rel.is_empty() {
            return Some(self.root.clone());
        }
        if rel.as_bytes().contains(&0) || rel.starts_with('/') {
            return None;
        }
        let mut out = self.root.clone();
        for comp in Path::new(rel).components() {
            match comp {
                Component::Normal(seg) => out.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        let canon = fs::canonicalize(&out).ok()?;
        if !canon.starts_with(&self.root) {
            return None;
        }
        Some(canon)
    }
}

impl Tree for DiskTree {
    fn kind(&self, path: &str) -> Option<Kind> {
        let target = self.resolve_contained(path)?;
        let meta = fs::metadata(&target).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_fifo() {
                return Some(Kind::Fifo);
            }
        }
        if meta.is_file() {
            Some(Kind::File)
        } else if meta.is_dir() {
            Some(Kind::Dir)
        } else {
            Some(Kind::Other)
        }
    }

    fn list(&self, dir: &str) -> Vec<String> {
        let Some(target) = self.resolve_contained(dir) else {
            return Vec::new();
        };
        let Ok(rd) = fs::read_dir(&target) else {
            return Vec::new();
        };
        rd.filter_map(|res| {
            res.ok()
                .and_then(|e| e.file_name().to_str().map(str::to_owned))
        })
        .collect()
    }

    fn read(&self, path: &str) -> Result<Zeroizing<Vec<u8>>, TreeReadError> {
        let target = self.resolve_contained(path).ok_or(TreeReadError)?;
        read_regular_bounded(&target).map_err(|_| TreeReadError)
    }
}

fn read_regular_bounded(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let lmeta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err("input path must be a regular file, not a symlink".to_owned());
    }
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened input: {e}"))?;
    if !same_regular_file(&lmeta, &fmeta) {
        return Err("input file changed while opening".to_owned());
    }
    let post = fs::symlink_metadata(path).map_err(|e| format!("cannot verify input file: {e}"))?;
    if post.file_type().is_symlink() || !same_regular_file(&post, &fmeta) {
        return Err("input file was replaced with a symlink or another file".to_owned());
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(u64::try_from(MAX_LOAD_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read input file: {e}"))?;
    if buf.len() > MAX_LOAD_BYTES {
        return Err("input file exceeds 4 MiB limit".to_owned());
    }
    Ok(buf)
}

pub(crate) fn set_once(
    slot: &mut Option<String>,
    args: &mut impl Iterator<Item = String>,
    missing: &str,
    flag: &str,
) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate {flag} option"));
    }
    let val = args.next().ok_or_else(|| missing.to_owned())?;
    if val.is_empty() {
        return Err(missing.to_owned());
    }
    *slot = Some(val);
    Ok(())
}
