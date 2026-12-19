//! Sandboxed Luau host (with Lua 5.4 fallback) for envs connectors and layout profiles.

#[cfg(all(feature = "luau", feature = "lua54"))]
compile_error!("features `luau` and `lua54` are mutually exclusive; pick one runtime");

#[cfg(not(any(feature = "luau", feature = "lua54")))]
compile_error!("one of features `luau` or `lua54` must be enabled for envs-lua");

mod config;
mod connector;
mod digest;
mod error;
mod host;
mod http;
mod layout;
mod local_export;
mod seal;
mod secret;
mod value;
mod vm;
mod wrangler;

pub use config::SandboxConfig;
pub use connector::{
    BuiltinConnector, ConnectorPushSummary, PushedSecretMetadata, extract_pushed_metadata,
};
pub use digest::{ScriptDigest, ScriptSource, ScriptTrust};
pub use error::SandboxError;
pub use host::HostContext;
pub use http::{
    DnsResolver, HttpPolicy, HttpResponseData, HttpTransport, HttpWireResponse,
    PreparedHttpRequest, SystemDnsResolver, UreqTransport, is_forbidden_ip,
};
pub use layout::{LayoutFileEntry, LayoutProfileDescriptor};
pub use local_export::{
    LocalDiffKind, LocalExportEntry, LocalExportPlan, LocalExportReport, LocalKeyDiff,
    apply_local_export,
};
pub use secret::{SecretEntry, SecretHandle, SecretStore};
pub use value::LuaValue;
pub use vm::{EvalOutcome, Sandbox};
pub use wrangler::{WranglerConfigInfo, extract_wrangler_vars, extract_wrangler_vars_from_str};

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
