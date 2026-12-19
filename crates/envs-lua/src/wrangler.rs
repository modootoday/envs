use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use toml_edit::Document;

use crate::error::SandboxError;

const WRANGLER_CONFIG_CANDIDATES: &[&str] = &["wrangler.toml", "wrangler.jsonc", "wrangler.json"];
const MAX_WRANGLER_CONFIG_BYTES: usize = 512 * 1024;

/// Read-only `vars` key names discovered in a sibling Wrangler configuration file.
///
/// Only variable names are extracted so connectors can emit `secrets.required` and refuse
/// var/secret name collisions before pushing; plaintext values are never retained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WranglerConfigInfo {
    pub source_file: Option<String>,
    pub var_keys: BTreeSet<String>,
}

/// Inspects `project_root` for `wrangler.toml`, `wrangler.jsonc`, or `wrangler.json` and extracts
/// plain variable key names for top-level `vars` and optional `env.<env_name>.vars`.
///
/// # Errors
/// Returns [`SandboxError::LayoutError`] if the project root is invalid, a candidate symlink
/// escapes `project_root`, the config exceeds size bounds, or parsing fails.
pub fn extract_wrangler_vars(
    project_root: &Path,
    env_name: Option<&str>,
) -> Result<WranglerConfigInfo, SandboxError> {
    let canon_root = fs::canonicalize(project_root)
        .map_err(|e| SandboxError::LayoutError(format!("cannot canonicalize project root: {e}")))?;

    for candidate in WRANGLER_CONFIG_CANDIDATES {
        let path = canon_root.join(candidate);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(SandboxError::LayoutError(format!(
                    "failed to stat `{candidate}`: {e}"
                )));
            }
        };

        let (open_path, stat_meta) = if meta.file_type().is_symlink() {
            let resolved = fs::canonicalize(&path).map_err(|_| {
                SandboxError::LayoutError(format!("cannot resolve symlink `{candidate}`"))
            })?;
            if !resolved.starts_with(&canon_root) {
                return Err(SandboxError::LayoutError(format!(
                    "`{candidate}` symlink escapes project root"
                )));
            }
            let target_meta = fs::metadata(&resolved).map_err(|e| {
                SandboxError::LayoutError(format!("failed to stat `{candidate}`: {e}"))
            })?;
            if !target_meta.is_file() {
                continue;
            }
            (resolved, target_meta)
        } else if meta.is_file() {
            (path, meta)
        } else {
            continue;
        };

        if stat_meta.len() > u64::try_from(MAX_WRANGLER_CONFIG_BYTES).unwrap_or(u64::MAX) {
            return Err(SandboxError::LayoutError(format!(
                "`{candidate}` exceeds {MAX_WRANGLER_CONFIG_BYTES} byte limit"
            )));
        }

        let file = File::open(&open_path)
            .map_err(|e| SandboxError::LayoutError(format!("failed to open `{candidate}`: {e}")))?;
        let file_meta = file
            .metadata()
            .map_err(|e| SandboxError::LayoutError(format!("failed to stat `{candidate}`: {e}")))?;
        if !same_regular_file(&stat_meta, &file_meta) {
            return Err(SandboxError::LayoutError(format!(
                "`{candidate}` changed while opening"
            )));
        }
        let mut buf = Vec::new();
        file.take(u64::try_from(MAX_WRANGLER_CONFIG_BYTES).unwrap_or(u64::MAX) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| SandboxError::LayoutError(format!("failed to read `{candidate}`: {e}")))?;
        if buf.len() > MAX_WRANGLER_CONFIG_BYTES {
            return Err(SandboxError::LayoutError(format!(
                "`{candidate}` exceeds {MAX_WRANGLER_CONFIG_BYTES} byte limit"
            )));
        }
        let text = String::from_utf8(buf)
            .map_err(|_| SandboxError::LayoutError(format!("`{candidate}` is not valid UTF-8")))?;

        return extract_wrangler_vars_from_str(candidate, &text, env_name);
    }

    Ok(WranglerConfigInfo::default())
}

/// Parses a single Wrangler config (`wrangler.toml`, `wrangler.jsonc`, or `wrangler.json`) from text.
///
/// # Errors
/// Returns [`SandboxError::LayoutError`] if the document is oversized or invalid syntax.
pub fn extract_wrangler_vars_from_str(
    file_name: &str,
    text: &str,
    env_name: Option<&str>,
) -> Result<WranglerConfigInfo, SandboxError> {
    if text.len() > MAX_WRANGLER_CONFIG_BYTES {
        return Err(SandboxError::LayoutError(format!(
            "`{file_name}` exceeds {MAX_WRANGLER_CONFIG_BYTES} byte limit"
        )));
    }
    if let Some(env) = env_name
        && (env.is_empty() || env.contains(['.', '/', '\\', '\0']))
    {
        return Err(SandboxError::LayoutError(
            "invalid Wrangler environment name".to_owned(),
        ));
    }

    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let var_keys = match ext.as_deref() {
        Some("toml") => parse_toml_vars(text, env_name)?,
        Some("jsonc") => {
            let stripped = strip_jsonc_comments_and_trailing_commas(text)?;
            parse_json_vars(&stripped, env_name)?
        }
        Some("json") => parse_json_vars(text, env_name)?,
        _ => {
            return Err(SandboxError::LayoutError(format!(
                "unsupported Wrangler config filename `{file_name}`"
            )));
        }
    };

    Ok(WranglerConfigInfo {
        source_file: Some(file_name.to_owned()),
        var_keys,
    })
}

fn parse_toml_vars(text: &str, env_name: Option<&str>) -> Result<BTreeSet<String>, SandboxError> {
    let doc = Document::parse(text).map_err(|e| {
        SandboxError::LayoutError(format!("invalid wrangler.toml: {}", e.message()))
    })?;

    let mut keys = BTreeSet::new();
    if let Some(vars) = doc.get("vars").and_then(|item| item.as_table_like()) {
        for (k, _) in vars.iter() {
            keys.insert(k.to_owned());
        }
    }
    if let Some(env) = env_name
        && let Some(env_tbl) = doc.get("env").and_then(|item| item.as_table_like())
        && let Some(named_tbl) = env_tbl.get(env).and_then(|item| item.as_table_like())
        && let Some(env_vars) = named_tbl.get("vars").and_then(|item| item.as_table_like())
    {
        for (k, _) in env_vars.iter() {
            keys.insert(k.to_owned());
        }
    }
    Ok(keys)
}

fn parse_json_vars(text: &str, env_name: Option<&str>) -> Result<BTreeSet<String>, SandboxError> {
    let root: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| SandboxError::LayoutError(format!("invalid Wrangler JSON: {e}")))?;

    let Some(root_obj) = root.as_object() else {
        return Err(SandboxError::LayoutError(
            "Wrangler config root must be a JSON object".to_owned(),
        ));
    };

    let mut keys = BTreeSet::new();
    if let Some(vars_obj) = root_obj.get("vars").and_then(serde_json::Value::as_object) {
        for k in vars_obj.keys() {
            keys.insert(k.clone());
        }
    }
    if let Some(env) = env_name
        && let Some(env_obj) = root_obj.get("env").and_then(serde_json::Value::as_object)
        && let Some(named_obj) = env_obj.get(env).and_then(serde_json::Value::as_object)
        && let Some(env_vars) = named_obj.get("vars").and_then(serde_json::Value::as_object)
    {
        for k in env_vars.keys() {
            keys.insert(k.clone());
        }
    }
    Ok(keys)
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> Result<String, SandboxError> {
    let bytes = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch_len;
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += ch_len;
            continue;
        }

        if ch == '/' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if next == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        no_comments.push('\n');
                    }
                    i += 1;
                }
                if i + 1 >= bytes.len() {
                    return Err(SandboxError::LayoutError(
                        "unterminated /* comment in Wrangler JSONC".to_owned(),
                    ));
                }
                i += 2;
                continue;
            }
        }

        no_comments.push(ch);
        i += ch_len;
    }

    // Second pass: drop commas immediately before `}` or `]` outside strings.
    let nc_bytes = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0usize;
    in_string = false;
    escaped = false;

    while j < nc_bytes.len() {
        let ch = no_comments[j..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            j += ch_len;
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            j += ch_len;
            continue;
        }

        if ch == ',' {
            let rest = no_comments[j + 1..].trim_start();
            if rest.starts_with('}') || rest.starts_with(']') {
                j += 1;
                continue;
            }
        }

        out.push(ch);
        j += ch_len;
    }

    Ok(out)
}

pub(crate) fn same_regular_file(expected: &fs::Metadata, opened: &fs::Metadata) -> bool {
    if !opened.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        expected.dev() == opened.dev() && expected.ino() == opened.ino()
    }
    #[cfg(not(unix))]
    {
        expected.len() == opened.len() && expected.modified().ok() == opened.modified().ok()
    }
}
