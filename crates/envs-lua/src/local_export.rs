use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use envs_ingest::{Dialect, Finding};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::SandboxError;
use crate::secret::SecretStore;
use crate::value::LuaValue;
use crate::wrangler::same_regular_file;

const MAX_TARGET_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LOCAL_EXPORT_PATH_LEN: usize = 256;
const MAX_EXPORT_ENTRIES: usize = 2048;

/// One key entry scheduled for lossless local export by `local.luau`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalExportEntry {
    pub name: String,
    pub version: u64,
    pub digest: String,
}

/// Validated declarative plan returned by `connectors/local.luau` (never accesses disk or plaintext).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalExportPlan {
    pub dialect: Dialect,
    pub target_path: String,
    pub scope: String,
    pub dry_run: bool,
    pub entries: Vec<LocalExportEntry>,
}

/// Classification of one key's digest change after rendering a local env file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalDiffKind {
    Added,
    Updated,
    Unchanged,
}

/// Per-key SHA-256 digest diff (never exposes plaintext values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalKeyDiff {
    pub name: String,
    pub kind: LocalDiffKind,
    pub before_digest: Option<String>,
    pub after_digest: String,
}

/// Outcome of applying (or dry-running) a [`LocalExportPlan`] via `envs-ingest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalExportReport {
    pub target_path: String,
    pub dialect: Dialect,
    pub dry_run: bool,
    pub before_digest: String,
    pub after_digest: String,
    pub changed: bool,
    pub diffs: Vec<LocalKeyDiff>,
    pub findings: Vec<Finding>,
}

impl LocalExportPlan {
    /// Validates and decodes the declarative table returned by `connectors/local.luau`.
    ///
    /// # Errors
    /// Returns [`SandboxError::LayoutError`] if any field is missing, invalid, or attempts path
    /// traversal.
    pub fn from_lua_value(value: &LuaValue) -> Result<Self, SandboxError> {
        let LuaValue::Map(root) = value else {
            return Err(SandboxError::LayoutError(
                "local export plan must be a table".to_owned(),
            ));
        };

        let target_path = require_str(root.get("target_path"), "target_path")?.to_owned();
        validate_relative_target_path(&target_path)?;

        let dialect_name = require_str(root.get("dialect"), "dialect")?;
        let dialect = Dialect::from_name(dialect_name).ok_or_else(|| {
            SandboxError::LayoutError(format!("unknown env dialect `{dialect_name}`"))
        })?;

        let scope = match root.get("scope") {
            Some(LuaValue::String(s)) => s.clone(),
            Some(_) => {
                return Err(SandboxError::LayoutError(
                    "local export `scope` must be a string".to_owned(),
                ));
            }
            None => "default".to_owned(),
        };

        let dry_run = match root.get("dry_run") {
            Some(LuaValue::Bool(b)) => *b,
            Some(_) => {
                return Err(SandboxError::LayoutError(
                    "local export `dry_run` must be a boolean".to_owned(),
                ));
            }
            None => false,
        };

        let raw_entries = match root.get("entries") {
            Some(LuaValue::Array(items)) => items.as_slice(),
            Some(LuaValue::Map(m)) if m.is_empty() => &[],
            _ => {
                return Err(SandboxError::LayoutError(
                    "local export plan requires `entries` array".to_owned(),
                ));
            }
        };
        if raw_entries.len() > MAX_EXPORT_ENTRIES {
            return Err(SandboxError::LayoutError(format!(
                "local export exceeds {MAX_EXPORT_ENTRIES} entries"
            )));
        }

        let mut seen = BTreeSet::new();
        let mut entries = Vec::with_capacity(raw_entries.len());
        for item in raw_entries {
            let LuaValue::Map(m) = item else {
                return Err(SandboxError::LayoutError(
                    "each local export entry must be a table".to_owned(),
                ));
            };
            let name = require_str(m.get("name"), "entries[].name")?.to_owned();
            if name.is_empty() || name.as_bytes().contains(&0) {
                return Err(SandboxError::LayoutError(
                    "local export entry name is invalid".to_owned(),
                ));
            }
            if !seen.insert(name.clone()) {
                return Err(SandboxError::LayoutError(format!(
                    "duplicate entry `{name}` in local export plan"
                )));
            }
            let Some(LuaValue::Integer(ver_raw)) = m.get("version") else {
                return Err(SandboxError::LayoutError(
                    "local export entry requires integer `version`".to_owned(),
                ));
            };
            let version = u64::try_from(*ver_raw).map_err(|_| {
                SandboxError::LayoutError("local export entry `version` must be >= 0".to_owned())
            })?;
            let digest = require_str(m.get("digest"), "entries[].digest")?.to_owned();
            entries.push(LocalExportEntry {
                name,
                version,
                digest,
            });
        }

        Ok(Self {
            dialect,
            target_path,
            scope,
            dry_run,
            entries,
        })
    }
}

/// Applies `plan` cleanly to `project_root/plan.target_path` using lossless `envs-ingest` editing.
///
/// Secret bytes are read directly from `secrets` inside Rust, never exposed to Lua or returned in
/// [`LocalExportReport`]. When `plan.dry_run` is `true`, no directories or files are written.
///
/// # Errors
/// Returns [`SandboxError::LayoutError`] on path/symlink escape or special files,
/// [`SandboxError::SecretNotFound`] if a planned secret is missing, or `LayoutError` if
/// `envs-ingest` refuses to parse or edit the file.
pub fn apply_local_export(
    project_root: &Path,
    plan: &LocalExportPlan,
    secrets: &SecretStore,
) -> Result<LocalExportReport, SandboxError> {
    validate_relative_target_path(&plan.target_path)?;
    let canon_root = fs::canonicalize(project_root)
        .map_err(|e| SandboxError::LayoutError(format!("cannot canonicalize project root: {e}")))?;
    let target = resolve_contained_target(&canon_root, &plan.target_path)?;

    let before = read_existing_target(&target)?;
    let before_digest = sha256_prefixed(before.as_slice());

    let mut doc = plan.dialect.parse(before.as_slice()).map_err(|e| {
        SandboxError::LayoutError(format!("failed to parse `{}`: {e}", plan.target_path))
    })?;

    let mut diffs = Vec::with_capacity(plan.entries.len());
    for entry in &plan.entries {
        let Some(handle) = secrets.handle_for(&entry.name) else {
            return Err(SandboxError::SecretNotFound {
                name: entry.name.clone(),
            });
        };
        if handle.version() != entry.version || handle.digest() != entry.digest {
            return Err(SandboxError::LayoutError(format!(
                "local export plan metadata mismatch for `{}`",
                entry.name
            )));
        }
        let secret_bytes = secrets.get_by_name(&entry.name)?;
        let secret_text = std::str::from_utf8(secret_bytes).map_err(|_| {
            SandboxError::LayoutError(format!("secret `{}` is not valid UTF-8", entry.name))
        })?;
        let after_val_digest = sha256_prefixed(secret_text.as_bytes());
        let existing_digest = doc
            .get(&entry.name)
            .map(|e| sha256_prefixed(e.value().as_bytes()));

        let kind = match existing_digest.as_deref() {
            Some(prev) if prev == after_val_digest => LocalDiffKind::Unchanged,
            Some(_) => {
                doc.set(&entry.name, secret_text).map_err(|e| {
                    SandboxError::LayoutError(format!("failed to set `{}`: {e}", entry.name))
                })?;
                LocalDiffKind::Updated
            }
            None => {
                doc.set(&entry.name, secret_text).map_err(|e| {
                    SandboxError::LayoutError(format!("failed to append `{}`: {e}", entry.name))
                })?;
                LocalDiffKind::Added
            }
        };

        diffs.push(LocalKeyDiff {
            name: entry.name.clone(),
            kind,
            before_digest: existing_digest,
            after_digest: after_val_digest,
        });
    }

    let after = plan.dialect.print(&doc);
    let after_digest = sha256_prefixed(after.as_slice());
    let changed = after.as_slice() != before.as_slice();
    let findings = doc.findings();

    if !plan.dry_run && changed {
        write_target_atomically(&canon_root, &plan.target_path, &target, after.as_slice())?;
    }

    Ok(LocalExportReport {
        target_path: plan.target_path.clone(),
        dialect: plan.dialect,
        dry_run: plan.dry_run,
        before_digest,
        after_digest,
        changed,
        diffs,
        findings,
    })
}

fn require_str<'a>(val: Option<&'a LuaValue>, field: &str) -> Result<&'a str, SandboxError> {
    match val {
        Some(LuaValue::String(s)) => Ok(s.as_str()),
        _ => Err(SandboxError::LayoutError(format!(
            "local export requires string `{field}`"
        ))),
    }
}

fn validate_relative_target_path(path: &str) -> Result<(), SandboxError> {
    if path.is_empty()
        || path.len() > MAX_LOCAL_EXPORT_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains(['\\', '\0', ':'])
        || path.bytes().any(|b| b.is_ascii_control())
    {
        return Err(SandboxError::LayoutError(
            "local export target_path must be a relative POSIX path".to_owned(),
        ));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".git") {
            return Err(SandboxError::LayoutError(
                "local export target_path contains forbidden segment".to_owned(),
            ));
        }
        let stem = seg.split('.').next().unwrap_or("");
        if is_windows_reserved_name(stem) {
            return Err(SandboxError::LayoutError(
                "local export target_path uses a reserved device filename".to_owned(),
            ));
        }
    }
    Ok(())
}

fn is_windows_reserved_name(stem: &str) -> bool {
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn resolve_contained_target(canon_root: &Path, rel: &str) -> Result<PathBuf, SandboxError> {
    let mut cur = canon_root.to_path_buf();
    let segments: Vec<&str> = rel.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::LayoutError(format!(
                        "refusing symlink segment `{seg}` in target path"
                    )));
                }
                if is_last {
                    if !meta.is_file() {
                        return Err(SandboxError::LayoutError(
                            "local export target is not a regular file".to_owned(),
                        ));
                    }
                } else {
                    if !meta.is_dir() {
                        return Err(SandboxError::LayoutError(
                            "local export parent component is not a directory".to_owned(),
                        ));
                    }
                    let canon_dir = fs::canonicalize(&cur).map_err(|e| {
                        SandboxError::LayoutError(format!("cannot canonicalize directory: {e}"))
                    })?;
                    if !canon_dir.starts_with(canon_root) {
                        return Err(SandboxError::LayoutError(
                            "local export parent escapes project root".to_owned(),
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SandboxError::LayoutError(format!(
                    "failed to inspect `{rel}`: {e}"
                )));
            }
        }
    }
    Ok(cur)
}

fn read_existing_target(target: &Path) -> Result<Zeroizing<Vec<u8>>, SandboxError> {
    let stat_meta = match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(SandboxError::LayoutError(
                    "local export target is not a regular file".to_owned(),
                ));
            }
            if meta.len() > u64::try_from(MAX_TARGET_FILE_BYTES).unwrap_or(u64::MAX) {
                return Err(SandboxError::LayoutError(format!(
                    "target file exceeds {MAX_TARGET_FILE_BYTES} byte limit"
                )));
            }
            meta
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Zeroizing::new(Vec::new()));
        }
        Err(e) => {
            return Err(SandboxError::LayoutError(format!(
                "failed to stat target file: {e}"
            )));
        }
    };

    let file = File::open(target)
        .map_err(|e| SandboxError::LayoutError(format!("failed to open target file: {e}")))?;
    let file_meta = file
        .metadata()
        .map_err(|e| SandboxError::LayoutError(format!("failed to stat opened target: {e}")))?;
    if !same_regular_file(&stat_meta, &file_meta) {
        return Err(SandboxError::LayoutError(
            "local export target changed while opening".to_owned(),
        ));
    }
    let post_lmeta = fs::symlink_metadata(target)
        .map_err(|e| SandboxError::LayoutError(format!("failed to verify target file: {e}")))?;
    if post_lmeta.file_type().is_symlink() || !same_regular_file(&post_lmeta, &file_meta) {
        return Err(SandboxError::LayoutError(
            "local export target replaced with symlink or different file".to_owned(),
        ));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(u64::try_from(MAX_TARGET_FILE_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| SandboxError::LayoutError(format!("failed to read target file: {e}")))?;
    if buf.len() > MAX_TARGET_FILE_BYTES {
        return Err(SandboxError::LayoutError(format!(
            "target file exceeds {MAX_TARGET_FILE_BYTES} byte limit"
        )));
    }
    Ok(buf)
}

fn write_target_atomically(
    canon_root: &Path,
    rel: &str,
    target: &Path,
    bytes: &[u8],
) -> Result<(), SandboxError> {
    let parent = target
        .parent()
        .ok_or_else(|| SandboxError::LayoutError("target has no parent directory".to_owned()))?;
    if !parent.starts_with(canon_root) {
        return Err(SandboxError::LayoutError(
            "target parent escapes project root".to_owned(),
        ));
    }

    // Create missing parent directories with private permissions (0700 on Unix).
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if fs::symlink_metadata(parent).is_err() {
        builder.create(parent).map_err(|e| {
            SandboxError::LayoutError(format!("failed to create directory for `{rel}`: {e}"))
        })?;
    }

    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        SandboxError::LayoutError(format!("cannot canonicalize parent for `{rel}`: {e}"))
    })?;
    if !canon_parent.starts_with(canon_root) {
        return Err(SandboxError::LayoutError(
            "target parent escapes project root".to_owned(),
        ));
    }

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| {
            let comps: Vec<_> = Path::new(s).components().collect();
            comps.len() == 1 && matches!(comps[0], Component::Normal(_))
        })
        .ok_or_else(|| SandboxError::LayoutError("invalid target filename".to_owned()))?;

    let tmp_name = format!(
        ".{file_name}.envs-tmp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let tmp_path = canon_parent.join(tmp_name);

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut tmp_file = open_opts.open(&tmp_path).map_err(|e| {
        SandboxError::LayoutError(format!("failed to open temp file for `{rel}`: {e}"))
    })?;

    if let Err(e) = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all()) {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SandboxError::LayoutError(format!(
            "failed to write `{rel}`: {e}"
        )));
    }
    drop(tmp_file);

    let canon_target = canon_parent.join(file_name);
    if !canon_target.starts_with(canon_root) {
        return Err(SandboxError::LayoutError(
            "target path escapes project root".to_owned(),
        ));
    }
    match fs::symlink_metadata(&canon_target) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(SandboxError::LayoutError(
                "local export destination is a symlink or non-regular file".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(SandboxError::LayoutError(format!(
                "failed to inspect `{rel}` before write: {e}"
            )));
        }
    }

    fs::rename(&tmp_path, &canon_target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        SandboxError::LayoutError(format!("failed to replace `{rel}`: {e}"))
    })?;

    #[cfg(unix)]
    if let Ok(dir) = File::open(&canon_parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}
