use std::collections::BTreeMap;

use envs_ingest::Dialect;
use envs_ingest::profile::{BUILTIN, Merge, Profile, Rank, Switch};

use crate::error::SandboxError;
use crate::value::LuaValue;

const MAX_PROFILE_FILES: usize = 64;
const MAX_PROFILE_PATH_LEN: usize = 256;

/// One file rule declared by a Lua custom layout profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutFileEntry {
    pub path: String,
    pub dialect: Dialect,
    pub required: bool,
}

/// Validated metadata returned by a Lua layout profile script (never accesses file contents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutProfileDescriptor {
    pub files: Vec<LayoutFileEntry>,
    pub rank: Rank,
    pub merge: Merge,
}

impl LayoutProfileDescriptor {
    /// Parses and validates a [`LuaValue`] returned by a layout profile script.
    ///
    /// # Errors
    /// Returns [`SandboxError::LayoutError`] if required fields are missing or malformed, or if
    /// any file path escapes the project root.
    pub fn from_lua_value(value: &LuaValue) -> Result<Self, SandboxError> {
        let LuaValue::Map(root) = value else {
            return Err(SandboxError::LayoutError(
                "layout profile must return a table".to_owned(),
            ));
        };

        let files_val = root.get("files").ok_or_else(|| {
            SandboxError::LayoutError("layout profile requires `files` list".to_owned())
        })?;
        let LuaValue::Array(items) = files_val else {
            return Err(SandboxError::LayoutError(
                "layout profile `files` must be an array".to_owned(),
            ));
        };
        if items.is_empty() || items.len() > MAX_PROFILE_FILES {
            return Err(SandboxError::LayoutError(format!(
                "layout profile `files` must contain 1..={MAX_PROFILE_FILES} entries"
            )));
        }

        let mut files = Vec::with_capacity(items.len());
        for item in items {
            files.push(parse_file_entry(item)?);
        }

        let rank = match root.get("rank") {
            Some(LuaValue::String(s)) => parse_rank(s)?,
            Some(_) => {
                return Err(SandboxError::LayoutError(
                    "layout profile `rank` must be a string".to_owned(),
                ));
            }
            None => Rank::Above,
        };

        let merge = match root.get("merge") {
            Some(LuaValue::String(s)) => parse_merge(s)?,
            Some(_) => {
                return Err(SandboxError::LayoutError(
                    "layout profile `merge` must be a string".to_owned(),
                ));
            }
            None => Merge::Last,
        };

        Ok(Self { files, rank, merge })
    }
}

fn parse_file_entry(item: &LuaValue) -> Result<LayoutFileEntry, SandboxError> {
    match item {
        LuaValue::String(path) => {
            validate_relative_layout_path(path)?;
            Ok(LayoutFileEntry {
                path: path.clone(),
                dialect: Dialect::Dotenv16,
                required: false,
            })
        }
        LuaValue::Map(map) => {
            let Some(LuaValue::String(path)) = map.get("path") else {
                return Err(SandboxError::LayoutError(
                    "file entry table requires string `path`".to_owned(),
                ));
            };
            validate_relative_layout_path(path)?;

            let dialect = match map.get("dialect") {
                Some(LuaValue::String(name)) => parse_dialect(name)?,
                Some(_) => {
                    return Err(SandboxError::LayoutError(
                        "file entry `dialect` must be a string".to_owned(),
                    ));
                }
                None => Dialect::Dotenv16,
            };

            let required = match map.get("required") {
                Some(LuaValue::Bool(b)) => *b,
                Some(_) => {
                    return Err(SandboxError::LayoutError(
                        "file entry `required` must be a boolean".to_owned(),
                    ));
                }
                None => false,
            };

            Ok(LayoutFileEntry {
                path: path.clone(),
                dialect,
                required,
            })
        }
        _ => Err(SandboxError::LayoutError(
            "each `files` element must be a path string or `{ path, dialect, required }` table"
                .to_owned(),
        )),
    }
}

fn validate_relative_layout_path(path: &str) -> Result<(), SandboxError> {
    if path.is_empty()
        || path.len() > MAX_PROFILE_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains(['\\', '\0', ':'])
        || path.bytes().any(|b| b.is_ascii_control())
    {
        return Err(SandboxError::LayoutError(
            "layout file path must be a relative POSIX path".to_owned(),
        ));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SandboxError::LayoutError(
                "layout file path cannot contain empty, `.`, or `..` segments".to_owned(),
            ));
        }
    }
    Ok(())
}

fn parse_dialect(name: &str) -> Result<Dialect, SandboxError> {
    Dialect::ALL
        .iter()
        .copied()
        .find(|d| d.name() == name)
        .ok_or_else(|| SandboxError::LayoutError(format!("unknown env dialect `{name}`")))
}

fn parse_rank(name: &str) -> Result<Rank, SandboxError> {
    match name {
        "above" => Ok(Rank::Above),
        "above_if_non_empty" | "above-if-non-empty" => Ok(Rank::AboveIfNonEmpty),
        "below" => Ok(Rank::Below),
        "ignored" => Ok(Rank::Ignored),
        _ => Err(SandboxError::LayoutError(format!(
            "unknown layout rank `{name}`"
        ))),
    }
}

fn parse_merge(name: &str) -> Result<Merge, SandboxError> {
    match name {
        "first" => Ok(Merge::First),
        "last" => Ok(Merge::Last),
        _ => Err(SandboxError::LayoutError(format!(
            "unknown layout merge rule `{name}`"
        ))),
    }
}

/// Returns the ordered list of built-in `envs-ingest` layout profile names without touching disk.
#[must_use]
pub(crate) fn builtin_profile_names() -> Vec<String> {
    BUILTIN.iter().map(|p| p.name.to_owned()).collect()
}

/// Serializes read-only metadata for a built-in `envs-ingest` layout profile as [`LuaValue`].
#[must_use]
pub(crate) fn describe_builtin_profile(name: &str) -> Option<LuaValue> {
    let profile = Profile::builtin(name)?;
    let mut map = BTreeMap::new();
    map.insert("name".to_owned(), LuaValue::String(profile.name.to_owned()));

    let mut reference = BTreeMap::new();
    reference.insert(
        "tool".to_owned(),
        LuaValue::String(profile.reference.tool.to_owned()),
    );
    reference.insert(
        "version".to_owned(),
        LuaValue::String(profile.reference.version.to_owned()),
    );
    reference.insert(
        "published".to_owned(),
        LuaValue::String(profile.reference.published.to_owned()),
    );
    map.insert("reference".to_owned(), LuaValue::Map(reference));

    let params = profile
        .params
        .iter()
        .map(|p| LuaValue::String(p.name.to_owned()))
        .collect();
    map.insert("params".to_owned(), LuaValue::Array(params));

    let lists = profile
        .lists
        .iter()
        .map(|l| LuaValue::String(l.name.to_owned()))
        .collect();
    map.insert("lists".to_owned(), LuaValue::Array(lists));

    let targets = profile
        .targets
        .iter()
        .map(|t| {
            let mut tgt = BTreeMap::new();
            tgt.insert("name".to_owned(), LuaValue::String(t.name.to_owned()));
            tgt.insert(
                "merge".to_owned(),
                LuaValue::String(format_merge_switch(t.merge)),
            );
            tgt.insert(
                "rank".to_owned(),
                LuaValue::String(format_rank_switch(t.process)),
            );
            tgt.insert(
                "stage_count".to_owned(),
                LuaValue::Integer(i64::try_from(t.stages.len()).unwrap_or(i64::MAX)),
            );
            tgt.insert("keys_only".to_owned(), LuaValue::Bool(t.keys_only));
            LuaValue::Map(tgt)
        })
        .collect();
    map.insert("targets".to_owned(), LuaValue::Array(targets));

    Some(LuaValue::Map(map))
}

fn format_merge_switch(switch: Switch<'_, Merge>) -> String {
    match switch {
        Switch::Fixed(Merge::First) => "first".to_owned(),
        Switch::Fixed(Merge::Last) => "last".to_owned(),
        Switch::By { param, .. } => format!("by:{param}"),
    }
}

fn format_rank_switch(switch: Switch<'_, Rank>) -> String {
    match switch {
        Switch::Fixed(Rank::Above) => "above".to_owned(),
        Switch::Fixed(Rank::AboveIfNonEmpty) => "above_if_non_empty".to_owned(),
        Switch::Fixed(Rank::Below) => "below".to_owned(),
        Switch::Fixed(Rank::Ignored) => "ignored".to_owned(),
        Switch::By { param, .. } => format!("by:{param}"),
    }
}
