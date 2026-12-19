use std::collections::BTreeSet;

use crate::digest::{ScriptDigest, ScriptSource};
use crate::error::SandboxError;
use crate::http::HttpPolicy;
use crate::value::LuaValue;

const LOCAL_BYTES: &[u8] = include_bytes!("../../../connectors/local.luau");
const LOCAL_DIGEST: [u8; 32] = [
    0xde, 0x02, 0xed, 0x5a, 0x04, 0xd6, 0xc5, 0x9a, 0x0e, 0x40, 0xbb, 0x2b, 0xb7, 0x46, 0x06, 0x68,
    0xe5, 0x7c, 0xea, 0x85, 0x15, 0xfc, 0x6e, 0xc1, 0xfd, 0xc3, 0x61, 0xb4, 0x99, 0x4b, 0xd3, 0xa0,
];

const CLOUDFLARE_WORKERS_BYTES: &[u8] =
    include_bytes!("../../../connectors/cloudflare-workers.luau");
const CLOUDFLARE_WORKERS_DIGEST: [u8; 32] = [
    0xa7, 0xee, 0xe2, 0x0e, 0xa9, 0x75, 0x4e, 0xbf, 0x02, 0x4d, 0xa8, 0x58, 0xe4, 0xa8, 0x64, 0xf6,
    0xc8, 0xda, 0x52, 0x2c, 0xea, 0x1f, 0x70, 0xbe, 0x33, 0x9e, 0xc0, 0x3e, 0x24, 0x41, 0x9d, 0xcd,
];

const GITHUB_ACTIONS_BYTES: &[u8] = include_bytes!("../../../connectors/github-actions.luau");
const GITHUB_ACTIONS_DIGEST: [u8; 32] = [
    0xd0, 0x19, 0xc1, 0x6c, 0x45, 0xeb, 0xbe, 0x25, 0xe5, 0x6c, 0x2a, 0xd2, 0x56, 0x71, 0xa6, 0x9a,
    0x99, 0xe9, 0x9b, 0xae, 0x76, 0xc2, 0xc0, 0xec, 0xff, 0x87, 0xea, 0xfe, 0xc8, 0x55, 0x21, 0x40,
];

/// First-party digest-pinned connectors embedded into `envs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinConnector {
    Local,
    CloudflareWorkers,
    GithubActions,
}

impl BuiltinConnector {
    /// Every built-in connector shipped in this release.
    pub const ALL: [Self; 3] = [Self::Local, Self::CloudflareWorkers, Self::GithubActions];

    /// Looks up a built-in connector by canonical kebab-case name.
    #[must_use]
    pub fn by_name(name: &str) -> Option<Self> {
        match name {
            "local" => Some(Self::Local),
            "cloudflare-workers" => Some(Self::CloudflareWorkers),
            "github-actions" => Some(Self::GithubActions),
            _ => None,
        }
    }

    /// Canonical connector name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::CloudflareWorkers => "cloudflare-workers",
            Self::GithubActions => "github-actions",
        }
    }

    /// Exact pinned SHA-256 script digest embedded with this connector.
    #[must_use]
    pub const fn digest(self) -> ScriptDigest {
        ScriptDigest::from_bytes(match self {
            Self::Local => LOCAL_DIGEST,
            Self::CloudflareWorkers => CLOUDFLARE_WORKERS_DIGEST,
            Self::GithubActions => GITHUB_ACTIONS_DIGEST,
        })
    }

    /// Exact lowercased HTTPS hostnames statically declared by this connector's manifest.
    #[must_use]
    pub const fn allowed_hosts(self) -> &'static [&'static str] {
        match self {
            Self::Local => &[],
            Self::CloudflareWorkers => &["api.cloudflare.com"],
            Self::GithubActions => &["api.github.com"],
        }
    }

    /// Builds the default [`HttpPolicy`] matching this connector's declared `allowed_hosts`.
    ///
    /// # Errors
    /// Returns [`SandboxError::HttpDenied`] if any static hostname fails policy validation.
    pub fn default_http_policy(self) -> Result<HttpPolicy, SandboxError> {
        HttpPolicy::with_allowed_hosts(self.allowed_hosts().iter().copied())
    }

    /// Returns a digest-pinned [`ScriptSource`] verified prior to VM execution.
    #[must_use]
    pub const fn source(self) -> ScriptSource<'static> {
        let bytes = match self {
            Self::Local => LOCAL_BYTES,
            Self::CloudflareWorkers => CLOUDFLARE_WORKERS_BYTES,
            Self::GithubActions => GITHUB_ACTIONS_BYTES,
        };
        ScriptSource::pinned(self.name(), bytes, self.digest())
    }
}

/// Non-secret metadata recorded for one pushed key returned by a remote connector script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushedSecretMetadata {
    pub name: String,
    pub version: u64,
    pub digest: String,
}

/// Structured push summary decoded from `cloudflare-workers.luau` / `github-actions.luau`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorPushSummary {
    pub connector: String,
    pub target_id: String,
    pub scope: String,
    pub dry_run: bool,
    pub secrets_required: Vec<String>,
    pub pushed: Vec<PushedSecretMetadata>,
}

/// Extracts non-secret metadata from a remote connector's return value so callers can append
/// matching rows to `envs-store::PushLedger`.
///
/// # Errors
/// Returns [`SandboxError::Runtime`] if the return value shape is malformed.
pub fn extract_pushed_metadata(value: &LuaValue) -> Result<ConnectorPushSummary, SandboxError> {
    let LuaValue::Map(root) = value else {
        return Err(SandboxError::Runtime(
            "connector result must be a table".to_owned(),
        ));
    };

    let connector = get_str(root.get("connector"), "connector")?.to_owned();
    let target_id = get_str(root.get("target_id"), "target_id")?.to_owned();
    let scope = get_str(root.get("scope"), "scope")?.to_owned();
    let dry_run = match root.get("dry_run") {
        Some(LuaValue::Bool(b)) => *b,
        None => false,
        Some(_) => {
            return Err(SandboxError::Runtime(
                "connector `dry_run` must be a boolean".to_owned(),
            ));
        }
    };

    let secrets_required = match root.get("secrets_required") {
        Some(LuaValue::Array(items)) => items
            .iter()
            .map(|item| match item {
                LuaValue::String(s) => Ok(s.clone()),
                _ => Err(SandboxError::Runtime(
                    "connector `secrets_required` items must be strings".to_owned(),
                )),
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(LuaValue::Map(m)) if m.is_empty() => Vec::new(),
        None => Vec::new(),
        Some(_) => {
            return Err(SandboxError::Runtime(
                "connector `secrets_required` must be an array".to_owned(),
            ));
        }
    };

    let raw_pushed = match root.get("pushed") {
        Some(LuaValue::Array(items)) => items.as_slice(),
        Some(LuaValue::Map(m)) if m.is_empty() => &[],
        _ => {
            return Err(SandboxError::Runtime(
                "connector result requires `pushed` array".to_owned(),
            ));
        }
    };
    let mut seen_names = BTreeSet::new();
    let mut pushed = Vec::with_capacity(raw_pushed.len());
    for item in raw_pushed {
        let LuaValue::Map(m) = item else {
            return Err(SandboxError::Runtime(
                "each `pushed` entry must be a table".to_owned(),
            ));
        };
        let name = get_str(m.get("name"), "pushed[].name")?.to_owned();
        if !seen_names.insert(name.clone()) {
            return Err(SandboxError::Runtime(format!(
                "duplicate `pushed` entry `{name}`"
            )));
        }
        let Some(LuaValue::Integer(ver_raw)) = m.get("version") else {
            return Err(SandboxError::Runtime(
                "pushed entry requires integer `version`".to_owned(),
            ));
        };
        let version = u64::try_from(*ver_raw)
            .map_err(|_| SandboxError::Runtime("pushed entry `version` must be >= 0".to_owned()))?;
        let digest = get_str(m.get("digest"), "pushed[].digest")?.to_owned();
        pushed.push(PushedSecretMetadata {
            name,
            version,
            digest,
        });
    }

    Ok(ConnectorPushSummary {
        connector,
        target_id,
        scope,
        dry_run,
        secrets_required,
        pushed,
    })
}

fn get_str<'a>(val: Option<&'a LuaValue>, field: &str) -> Result<&'a str, SandboxError> {
    match val {
        Some(LuaValue::String(s)) if !s.is_empty() => Ok(s.as_str()),
        _ => Err(SandboxError::Runtime(format!(
            "connector result requires non-empty string `{field}`"
        ))),
    }
}
