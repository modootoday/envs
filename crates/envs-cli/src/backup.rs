//! Hardened catalog snapshot backup and verified restore commands: `backup` and `restore`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use envs_core::op::State;
use envs_crypto::hex;
use envs_crypto::kdf::sha256;
use envs_crypto::random;
use envs_store::{Catalog, CatalogState, Session, StoreError, TrustStore, replay};

use crate::args::Env;
use crate::catalog::{
    load_optional_profile, open_trust_store, report_store_error, resolve_catalog_path,
    same_regular_file,
};

const MAX_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;
const COPY_CHUNK_BYTES: usize = 64 * 1024;

pub const BACKUP_USAGE: &str = "Usage: envs backup --to <snapshot> [--catalog <path>] [--force]\n";
pub const RESTORE_USAGE: &str = "Usage: envs restore <snapshot> [--to <catalog> | --catalog <path>] \
[--force] [--trust]\n";

#[derive(Debug, Default)]
struct BackupArgs {
    catalog: Option<String>,
    to: Option<String>,
    force: bool,
}

#[derive(Debug, Default)]
struct RestoreArgs {
    snapshot: Option<String>,
    to: Option<String>,
    catalog: Option<String>,
    force: bool,
    trust: bool,
}

struct TempGuard(Option<PathBuf>);

impl TempGuard {
    fn disarmed() -> Self {
        Self(None)
    }

    fn arm(&mut self, path: PathBuf) {
        self.0 = Some(path);
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn parse_backup(mut args: impl Iterator<Item = String>) -> Result<BackupArgs, String> {
    let mut out = BackupArgs::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--catalog" => out.catalog = Some(next_path(&mut args, "--catalog needs a path")?),
            "--to" => out.to = Some(next_path(&mut args, "--to needs a snapshot path")?),
            "--force" => out.force = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if out.to.is_none() {
        return Err("--to is required".to_owned());
    }
    Ok(out)
}

fn parse_restore(mut args: impl Iterator<Item = String>) -> Result<RestoreArgs, String> {
    let mut out = RestoreArgs::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--catalog" => out.catalog = Some(next_path(&mut args, "--catalog needs a path")?),
            "--to" => out.to = Some(next_path(&mut args, "--to needs a catalog path")?),
            "--force" => out.force = true,
            "--trust" => out.trust = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if out.snapshot.is_none() => out.snapshot = Some(arg),
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if out.snapshot.as_deref().is_none_or(str::is_empty) {
        return Err("missing snapshot file path".to_owned());
    }
    if out.to.is_some() && out.catalog.is_some() {
        return Err("pass either --to or --catalog, not both".to_owned());
    }
    Ok(out)
}

pub fn run_backup(
    args: impl Iterator<Item = String>,
    env: &Env,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_backup(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{BACKUP_USAGE}");
            return ExitCode::from(2);
        }
    };
    let profile = match load_optional_profile(env, err) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let src_path = resolve_catalog_path(parsed.catalog.as_deref(), env, &profile);
    let dst_raw = parsed.to.as_deref().unwrap_or_default();
    let dst_path = Path::new(dst_raw);
    let (staged, state) = match stage_verified_copy(&src_path, dst_path, parsed.force, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if let Err(code) = finalize_staged_file(staged, &src_path, dst_path, parsed.force, None, err) {
        return code;
    }
    if writeln!(
        out,
        "backed up {} (seq {}, genesis {})",
        dst_raw.escape_debug(),
        state.head_seq(),
        hex::lower(&state.genesis_hash)
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub fn run_restore(
    args: impl Iterator<Item = String>,
    env: &Env,
    _input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_restore(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{RESTORE_USAGE}");
            return ExitCode::from(2);
        }
    };
    let trust = match open_trust_store(env, err) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let profile = match load_optional_profile(env, err) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let explicit_dst = parsed.to.as_deref().or(parsed.catalog.as_deref());
    let dst_path = resolve_catalog_path(explicit_dst, env, &profile);
    let src_path = Path::new(parsed.snapshot.as_deref().unwrap_or_default());
    let (staged, state) = match stage_verified_copy(src_path, &dst_path, parsed.force, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let trust_ctx = (&trust, &state, parsed.trust);
    if let Err(code) = verify_restore_trust(&trust, &staged.resolved_dst, &state, parsed.trust, err)
    {
        return code;
    }
    let (resolved_dst, was_trusted) = match finalize_staged_file(
        staged,
        src_path,
        &dst_path,
        parsed.force,
        Some(trust_ctx),
        err,
    ) {
        Ok(v) => v,
        Err(code) => return code,
    };
    commit_restored_trust(
        trust,
        &resolved_dst,
        &state,
        was_trusted,
        parsed.force,
        out,
        err,
    )
}

fn commit_restored_trust(
    trust: TrustStore,
    resolved_dst: &Path,
    state: &CatalogState,
    was_trusted: bool,
    force: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let cleanup = |err: &mut dyn Write| {
        if force {
            let _ = writeln!(
                err,
                "envs: warning: destination was overwritten before trust verification failed; inspect or re-restore"
            );
        } else {
            let _ = fs::remove_file(resolved_dst);
        }
    };
    if !was_trusted {
        let key = resolved_dst.to_string_lossy();
        match trust.expected_at(&key, &state.genesis_hash) {
            Ok(Some(expected)) if expected != state.genesis_hash => {
                cleanup(err);
                return fail(
                    err,
                    &format!(
                        "destination already holds trusted catalog (genesis {}), refusing replacement with {}",
                        hex::lower(&expected),
                        hex::lower(&state.genesis_hash)
                    ),
                );
            }
            Err(e) => {
                cleanup(err);
                return report_store_error(err, &e);
            }
            _ => {}
        }
        if let Err(e) = trust.trust(&state.genesis_hash, Some(resolved_dst)) {
            cleanup(err);
            return report_store_error(err, &e);
        }
    }
    if let Err(e) = Session::open(resolved_dst, trust, Some(&state.genesis_hash)) {
        cleanup(err);
        return report_store_error(err, &e);
    }
    let escaped = resolved_dst.display().to_string();
    if writeln!(
        out,
        "restored {} (seq {}, genesis {})",
        escaped.escape_debug(),
        state.head_seq(),
        hex::lower(&state.genesis_hash)
    )
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

struct StagedSnapshot {
    tmp_path: PathBuf,
    canon_dst_dir: PathBuf,
    resolved_dst: PathBuf,
    guard: TempGuard,
    src_lmeta: fs::Metadata,
    bytes_copied: u64,
}

fn stage_verified_copy(
    src_path: &Path,
    dst_path: &Path,
    force: bool,
    err: &mut impl Write,
) -> Result<(StagedSnapshot, CatalogState), ExitCode> {
    let (src_file, src_lmeta) = open_verified_regular(src_path, err)?;
    let (canon_dst_dir, resolved_dst) = resolve_dest_paths(dst_path, err)?;
    check_dest_slot(dst_path, &resolved_dst, &src_lmeta, force, err)?;
    let mut guard = TempGuard::disarmed();
    let (tmp_path, bytes_copied) = copy_and_verify_temp(
        src_path,
        src_file,
        &src_lmeta,
        &canon_dst_dir,
        &mut guard,
        err,
    )?;
    let state = verify_snapshot_catalog(&tmp_path, err)?;
    Ok((
        StagedSnapshot {
            tmp_path,
            canon_dst_dir,
            resolved_dst,
            guard,
            src_lmeta,
            bytes_copied,
        },
        state,
    ))
}

fn copy_and_verify_temp(
    src_path: &Path,
    mut src_file: File,
    src_lmeta: &fs::Metadata,
    canon_dst_dir: &Path,
    guard: &mut TempGuard,
    err: &mut impl Write,
) -> Result<(PathBuf, u64), ExitCode> {
    let (tmp_path, mut tmp_file) = create_temp_file(canon_dst_dir, err)?;
    guard.arm(tmp_path.clone());
    let (bytes_copied, digest) = stream_copy_bounded(&mut src_file, &mut tmp_file, err)?;
    if tmp_file.sync_all().is_err() {
        return Err(fail(err, "failed syncing temporary snapshot"));
    }
    reverify_source(src_path, &src_file, src_lmeta, bytes_copied, err)?;
    verify_temp_digest(&mut tmp_file, bytes_copied, &digest, err)?;
    Ok((tmp_path, bytes_copied))
}

fn finalize_staged_file(
    mut staged: StagedSnapshot,
    src_path: &Path,
    dst_path: &Path,
    force: bool,
    restore_trust: Option<(&TrustStore, &CatalogState, bool)>,
    err: &mut impl Write,
) -> Result<(PathBuf, bool), ExitCode> {
    let (canon_dst_dir, resolved_dst) = resolve_dest_paths(dst_path, err)?;
    if canon_dst_dir != staged.canon_dst_dir || resolved_dst != staged.resolved_dst {
        return Err(fail(err, "destination directory changed before finalizing"));
    }
    check_dest_slot(dst_path, &resolved_dst, &staged.src_lmeta, force, err)?;
    let src_now = fs::symlink_metadata(src_path)
        .map_err(|e| fail(err, &format!("cannot re-stat source: {e}")))?;
    if src_now.file_type().is_symlink()
        || !same_regular_file(&staged.src_lmeta, &src_now)
        || src_now.len() != staged.bytes_copied
        || staged.src_lmeta.modified().ok() != src_now.modified().ok()
    {
        return Err(fail(err, "source changed before finalizing"));
    }
    let was_trusted = if let Some((trust, state, explicit_trust)) = restore_trust {
        verify_restore_trust(trust, &resolved_dst, state, explicit_trust, err)?
    } else {
        false
    };
    place_staged_file(&staged.tmp_path, &resolved_dst, force, err)?;
    if force {
        staged.guard.disarm();
    }
    sync_parent_dir(&canon_dst_dir, err)?;
    Ok((resolved_dst, was_trusted))
}

fn place_staged_file(
    tmp_path: &Path,
    resolved_dst: &Path,
    force: bool,
    err: &mut impl Write,
) -> Result<(), ExitCode> {
    if !force {
        return match fs::hard_link(tmp_path, resolved_dst) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(fail(
                err,
                "destination already exists; pass --force to overwrite",
            )),
            Err(e) => Err(fail(err, &format!("cannot link snapshot into place: {e}"))),
        };
    }
    fs::rename(tmp_path, resolved_dst)
        .map_err(|e| fail(err, &format!("cannot move snapshot into place: {e}")))
}

fn sync_parent_dir(dir: &Path, err: &mut impl Write) -> Result<(), ExitCode> {
    #[cfg(unix)]
    {
        let handle = File::open(dir)
            .map_err(|e| fail(err, &format!("cannot open destination directory: {e}")))?;
        handle
            .sync_all()
            .map_err(|e| fail(err, &format!("cannot sync destination directory: {e}")))?;
    }
    #[cfg(not(unix))]
    let _ = (dir, err);
    Ok(())
}

fn open_verified_regular(
    path: &Path,
    err: &mut impl Write,
) -> Result<(File, fs::Metadata), ExitCode> {
    let lmeta = fs::symlink_metadata(path)
        .map_err(|e| fail(err, &format!("cannot stat {}: {e}", path.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(fail(err, "source must be a regular file, not a symlink"));
    }
    let file =
        File::open(path).map_err(|e| fail(err, &format!("cannot open {}: {e}", path.display())))?;
    let fmeta = file
        .metadata()
        .map_err(|e| fail(err, &format!("cannot stat opened file: {e}")))?;
    if !same_regular_file(&lmeta, &fmeta) {
        return Err(fail(err, "source file changed while opening"));
    }
    let post = fs::symlink_metadata(path)
        .map_err(|e| fail(err, &format!("cannot verify {}: {e}", path.display())))?;
    if post.file_type().is_symlink() || !same_regular_file(&post, &fmeta) {
        return Err(fail(
            err,
            "source was replaced with a symlink or another file",
        ));
    }
    Ok((file, fmeta))
}

fn reverify_source(
    src_path: &Path,
    src_file: &File,
    src_lmeta: &fs::Metadata,
    bytes_copied: u64,
    err: &mut impl Write,
) -> Result<(), ExitCode> {
    let fmeta = src_file
        .metadata()
        .map_err(|e| fail(err, &format!("cannot stat source file: {e}")))?;
    let pmeta = fs::symlink_metadata(src_path)
        .map_err(|e| fail(err, &format!("cannot stat source path: {e}")))?;
    let mtime_ok = src_lmeta.modified().ok() == fmeta.modified().ok();
    if pmeta.file_type().is_symlink()
        || !same_regular_file(src_lmeta, &fmeta)
        || !same_regular_file(src_lmeta, &pmeta)
        || fmeta.len() != bytes_copied
        || pmeta.len() != bytes_copied
        || !mtime_ok
    {
        return Err(fail(err, "source changed during copy"));
    }
    Ok(())
}

fn resolve_dest_paths(dst: &Path, err: &mut impl Write) -> Result<(PathBuf, PathBuf), ExitCode> {
    let parent = match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if let Err(e) = builder.create(parent) {
        return Err(fail(
            err,
            &format!("cannot create destination directory: {e}"),
        ));
    }
    let canon = fs::canonicalize(parent)
        .map_err(|e| fail(err, &format!("cannot resolve destination directory: {e}")))?;
    let meta = fs::symlink_metadata(&canon)
        .map_err(|e| fail(err, &format!("cannot stat destination directory: {e}")))?;
    if !meta.is_dir() {
        return Err(fail(err, "destination parent is not a directory"));
    }
    let name = dst
        .file_name()
        .ok_or_else(|| fail(err, "destination path has no file name"))?;
    Ok((canon.clone(), canon.join(name)))
}

fn check_dest_slot(
    raw_dst: &Path,
    resolved_dst: &Path,
    src_meta: &fs::Metadata,
    force: bool,
    err: &mut impl Write,
) -> Result<(), ExitCode> {
    for candidate in [raw_dst, resolved_dst] {
        match fs::symlink_metadata(candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(fail(
                        err,
                        "destination must be a regular file, never a symlink or directory",
                    ));
                }
                if same_regular_file(src_meta, &meta) {
                    return Err(fail(
                        err,
                        "source and destination refer to the same file; refusing self-overwrite",
                    ));
                }
                if !force {
                    return Err(fail(
                        err,
                        "destination already exists; pass --force to overwrite",
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(fail(err, &format!("cannot stat destination: {e}"))),
        }
    }
    Ok(())
}

fn create_temp_file(dir: &Path, err: &mut impl Write) -> Result<(PathBuf, File), ExitCode> {
    let suffix = random::bytes::<8>().map_err(|e| fail(err, &format!("{e}")))?;
    let path = dir.join(format!(".envs-tmp-{}", hex::lower(&suffix)));
    let mut opts = OpenOptions::new();
    opts.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&path)
        .map_err(|e| fail(err, &format!("cannot create temporary snapshot: {e}")))?;
    Ok((path, file))
}

fn read_full_chunk(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn stream_copy_bounded(
    src: &mut File,
    dst: &mut File,
    err: &mut impl Write,
) -> Result<(u64, [u8; 32]), ExitCode> {
    let mut total: u64 = 0;
    let mut digest = [0u8; 32];
    let mut block = vec![0u8; 32 + COPY_CHUNK_BYTES];
    loop {
        let n = read_full_chunk(src, &mut block[32..])
            .map_err(|e| fail(err, &format!("read error while copying: {e}")))?;
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        total = total
            .checked_add(n_u64)
            .filter(|&v| v <= MAX_SNAPSHOT_BYTES)
            .ok_or_else(|| fail(err, "snapshot exceeds 256 MiB limit"))?;
        dst.write_all(&block[32..32 + n])
            .map_err(|e| fail(err, &format!("write error while staging: {e}")))?;
        block[..32].copy_from_slice(&digest);
        digest = sha256(&block[..32 + n]);
    }
    Ok((total, digest))
}

fn verify_temp_digest(
    file: &mut File,
    expected_bytes: u64,
    expected_digest: &[u8; 32],
    err: &mut impl Write,
) -> Result<(), ExitCode> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| fail(err, &format!("cannot rewind staged snapshot: {e}")))?;
    let mut total: u64 = 0;
    let mut digest = [0u8; 32];
    let mut block = vec![0u8; 32 + COPY_CHUNK_BYTES];
    loop {
        let n = read_full_chunk(file, &mut block[32..])
            .map_err(|e| fail(err, &format!("cannot verify staged snapshot: {e}")))?;
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        total = total.saturating_add(n_u64);
        block[..32].copy_from_slice(&digest);
        digest = sha256(&block[..32 + n]);
    }
    if total != expected_bytes || digest != *expected_digest {
        return Err(fail(
            err,
            "staged snapshot failed byte-for-byte digest verification",
        ));
    }
    Ok(())
}

fn verify_snapshot_catalog(path: &Path, err: &mut impl Write) -> Result<CatalogState, ExitCode> {
    let catalog = Catalog::open_read_only(path).map_err(|e| report_store_error(err, &e))?;
    let rows = catalog.rows().map_err(|e| report_store_error(err, &e))?;
    let state = replay(catalog.catalog_id(), &rows)
        .map_err(|e| report_store_error(err, &StoreError::Replay(e)))?;
    let mut missing: usize = 0;
    for secret in state.secrets.values() {
        for ver in &secret.versions {
            if ver.state == State::Destroyed {
                continue;
            }
            let Some(bytes) = catalog
                .blob(&ver.payload_hash)
                .map_err(|e| report_store_error(err, &e))?
            else {
                missing += 1;
                continue;
            };
            if u64::try_from(bytes.len()).ok() != Some(ver.payload_len)
                || sha256(&bytes) != ver.payload_hash
            {
                return Err(fail(
                    err,
                    "snapshot blob failed length or SHA-256 verification",
                ));
            }
        }
    }
    if missing > 0 {
        return Err(fail(
            err,
            &format!("snapshot is missing {missing} sealed blobs"),
        ));
    }
    Ok(state)
}

fn verify_restore_trust(
    trust: &TrustStore,
    resolved_dst: &Path,
    state: &CatalogState,
    explicit_trust: bool,
    err: &mut impl Write,
) -> Result<bool, ExitCode> {
    let key = resolved_dst.to_string_lossy();
    if let Some(expected) = trust
        .expected_at(&key, &state.genesis_hash)
        .map_err(|e| report_store_error(err, &e))?
        && expected != state.genesis_hash
    {
        return Err(fail(
            err,
            &format!(
                "destination already holds trusted catalog (genesis {}), refusing replacement with {}",
                hex::lower(&expected),
                hex::lower(&state.genesis_hash)
            ),
        ));
    }
    let existing = trust
        .load(&state.genesis_hash)
        .map_err(|e| report_store_error(err, &e))?;
    let Some(rec) = existing else {
        if explicit_trust {
            return Ok(false);
        }
        return Err(fail(
            err,
            &format!(
                "snapshot catalog is not trusted (genesis {}); inspect it and pass --trust",
                hex::lower(&state.genesis_hash)
            ),
        ));
    };
    if let Some(expected_id) = rec.catalog_id
        && expected_id != state.catalog_id
    {
        return Err(fail(err, "snapshot catalog_id disagrees with trust record"));
    }
    if let Some((last_seq, last_hash)) = rec.last {
        if state.head_seq() < last_seq {
            return Err(fail(
                err,
                &format!(
                    "snapshot was rolled back: trusted entry {last_seq}, snapshot ends at {}",
                    state.head_seq()
                ),
            ));
        }
        if state.hash_at(last_seq) != Some(last_hash) {
            return Err(fail(
                err,
                &format!("snapshot forked at trusted entry {last_seq}"),
            ));
        }
    }
    Ok(true)
}

fn next_path(args: &mut impl Iterator<Item = String>, missing: &str) -> Result<String, String> {
    let val = args.next().ok_or_else(|| missing.to_owned())?;
    if val.is_empty() {
        return Err(missing.to_owned());
    }
    Ok(val)
}

fn fail(err: &mut impl Write, message: &str) -> ExitCode {
    let _ = writeln!(err, "envs: {message}");
    ExitCode::FAILURE
}
