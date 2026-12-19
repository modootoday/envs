use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;

use mlua::{Lua, Table, Value};

use crate::config::SandboxConfig;
use crate::error::SandboxError;
use crate::http::{
    DnsResolver, HttpExecutor, HttpPolicy, HttpTransport, SystemDnsResolver, UreqTransport,
    prepare_http_request,
};
use crate::layout::{builtin_profile_names, describe_builtin_profile};
use crate::seal::seal_github_actions;
use crate::secret::{SecretHandle, SecretStore};
use crate::value::LuaValue;
use crate::vm::{BudgetPauseGuard, ExecutionBudget};

const MAX_JSON_INPUT_BYTES: usize = 1024 * 1024;
const MAX_URL_ENCODE_INPUT_BYTES: usize = 4096;

/// Host capabilities granted to one sandboxed script invocation.
///
/// By default, secret store is empty and outbound HTTP is denied (`http_policy = None`).
#[derive(Clone)]
pub struct HostContext {
    secrets: Arc<SecretStore>,
    http_policy: Option<HttpPolicy>,
    dns_resolver: Arc<dyn DnsResolver>,
    http_transport: Arc<dyn HttpTransport>,
    seal_enabled: bool,
    params: BTreeMap<String, LuaValue>,
}

impl Default for HostContext {
    fn default() -> Self {
        Self::new()
    }
}

impl HostContext {
    /// Creates a minimal host context with an empty secret store, sealing enabled, and HTTP denied.
    #[must_use]
    pub fn new() -> Self {
        Self {
            secrets: Arc::new(SecretStore::new()),
            http_policy: None,
            dns_resolver: Arc::new(SystemDnsResolver::default()),
            http_transport: Arc::new(UreqTransport::new()),
            seal_enabled: true,
            params: BTreeMap::new(),
        }
    }

    /// Attaches the registry of zeroized secrets addressable through opaque `SecretRef` handles.
    #[must_use]
    pub fn with_secrets(mut self, secrets: SecretStore) -> Self {
        self.secrets = Arc::new(secrets);
        self
    }

    /// Grants outbound HTTPS access restricted to `policy.allowed_hosts`.
    #[must_use]
    pub fn with_http_policy(mut self, policy: HttpPolicy) -> Self {
        self.http_policy = Some(policy);
        self
    }

    /// Overrides DNS resolution (primarily for deterministic SSRF and rebinding tests).
    #[must_use]
    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = resolver;
        self
    }

    /// Overrides the HTTP transport (for mock connector tests).
    #[must_use]
    pub fn with_http_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.http_transport = transport;
        self
    }

    /// Enables or disables `host.seal_github_actions`.
    #[must_use]
    pub const fn with_seal_enabled(mut self, enabled: bool) -> Self {
        self.seal_enabled = enabled;
        self
    }

    /// Registers one read-only configuration parameter exposed under `host.params[key]`.
    #[must_use]
    pub fn with_param(mut self, key: impl Into<String>, value: LuaValue) -> Self {
        self.params.insert(key.into(), value);
        self
    }

    /// Registers multiple read-only configuration parameters exposed under `host.params`.
    #[must_use]
    pub fn with_params<I, K>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = (K, LuaValue)>,
        K: Into<String>,
    {
        for (k, v) in params {
            self.params.insert(k.into(), v);
        }
        self
    }

    /// Borrows the attached secret store.
    #[must_use]
    pub fn secrets(&self) -> &SecretStore {
        &self.secrets
    }
}

impl fmt::Debug for HostContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostContext")
            .field("secret_count", &self.secrets.len())
            .field("http_enabled", &self.http_policy.is_some())
            .field("seal_enabled", &self.seal_enabled)
            .field("param_count", &self.params.len())
            .finish_non_exhaustive()
    }
}

pub(crate) fn mount_host(
    lua: &Lua,
    env: &Table,
    ctx: &HostContext,
    config: &SandboxConfig,
    budget: &Arc<ExecutionBudget>,
) -> Result<(), SandboxError> {
    let host_tbl = lua
        .create_table()
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    mount_secret_fns(lua, &host_tbl, &ctx.secrets)?;
    mount_seal_fn(lua, &host_tbl, ctx)?;
    mount_http_fn(lua, &host_tbl, ctx, config, budget)?;
    mount_json_decode_fn(lua, &host_tbl, config)?;
    mount_url_encode_fn(lua, &host_tbl)?;
    mount_params_tbl(lua, &host_tbl, &ctx.params)?;
    mount_layout_tbl(lua, &host_tbl)?;

    let frozen_host = freeze_table(lua, &host_tbl)?;
    env.set("host", frozen_host)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

fn mount_secret_fns(
    lua: &Lua,
    host_tbl: &Table,
    secrets: &Arc<SecretStore>,
) -> Result<(), SandboxError> {
    let store = Arc::clone(secrets);
    let get_secret = lua
        .create_function(
            move |_, name: String| -> mlua::Result<Option<SecretHandle>> {
                Ok(store.handle_for(&name))
            },
        )
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    host_tbl
        .set("secret", get_secret)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    let store_list = Arc::clone(secrets);
    let list_secrets = lua
        .create_function(move |lua, ()| -> mlua::Result<Table> {
            let tbl = lua.create_table()?;
            for (idx, handle) in store_list.handles().into_iter().enumerate() {
                tbl.set(idx + 1, handle)?;
            }
            Ok(tbl)
        })
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    host_tbl
        .set("list_secrets", list_secrets)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

fn mount_seal_fn(lua: &Lua, host_tbl: &Table, ctx: &HostContext) -> Result<(), SandboxError> {
    let secrets = Arc::clone(&ctx.secrets);
    let seal_enabled = ctx.seal_enabled;
    let seal_fn = lua
        .create_function(
            move |_, (secret_val, pubkey_b64): (Value, String)| -> mlua::Result<String> {
                if !seal_enabled {
                    return Err(mlua::Error::external(SandboxError::CapabilityDenied(
                        "seal_github_actions",
                    )));
                }
                let Value::UserData(ud) = secret_val else {
                    return Err(mlua::Error::external(SandboxError::Runtime(
                        "seal_github_actions requires a SecretRef handle".to_owned(),
                    )));
                };
                if !ud.is::<SecretHandle>() {
                    return Err(mlua::Error::external(SandboxError::Runtime(
                        "seal_github_actions requires a SecretRef handle".to_owned(),
                    )));
                }
                let handle = ud.borrow::<SecretHandle>()?;
                let plaintext = secrets
                    .get_by_handle(&handle)
                    .map_err(mlua::Error::external)?;
                seal_github_actions(plaintext, &pubkey_b64).map_err(mlua::Error::external)
            },
        )
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    host_tbl
        .set("seal_github_actions", seal_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

fn mount_http_fn(
    lua: &Lua,
    host_tbl: &Table,
    ctx: &HostContext,
    config: &SandboxConfig,
    budget: &Arc<ExecutionBudget>,
) -> Result<(), SandboxError> {
    let executor = ctx.http_policy.as_ref().and_then(|policy| {
        if policy.allowed_hosts.is_empty() {
            None
        } else {
            Some((
                policy.clone(),
                Arc::new(HttpExecutor::new(
                    policy.clone(),
                    Arc::clone(&ctx.dns_resolver),
                    Arc::clone(&ctx.http_transport),
                    Arc::clone(&ctx.secrets),
                )),
            ))
        }
    });

    let secrets = Arc::clone(&ctx.secrets);
    let max_depth = config.max_output_depth;
    let max_nodes = config.max_output_nodes;
    let shared_budget = Arc::clone(budget);

    let http_fn = lua
        .create_function(move |lua, req_tbl: Table| -> mlua::Result<Table> {
            let Some((policy, exec)) = &executor else {
                return Err(mlua::Error::external(SandboxError::CapabilityDenied(
                    "http",
                )));
            };

            // Count request slots upfront so oversized request errors cannot act as an
            // unlimited offline secret-length oracle.
            exec.reserve_slot().map_err(mlua::Error::external)?;

            let prepared = prepare_http_request(&req_tbl, policy, &secrets, max_depth, max_nodes)
                .map_err(mlua::Error::external)?;

            let wire = {
                let _pause = BudgetPauseGuard::new(&shared_budget);
                exec.resolve_and_send(&prepared)
                    .map_err(mlua::Error::external)?
            };

            let response = exec
                .finalize_response(wire)
                .map_err(mlua::Error::external)?;

            let resp_tbl = lua.create_table()?;
            resp_tbl.set("status", response.status)?;
            let hdr_tbl = lua.create_table()?;
            for (k, v) in response.headers {
                hdr_tbl.set(k, v)?;
            }
            resp_tbl.set("headers", hdr_tbl)?;
            resp_tbl.set("body", response.body)?;
            Ok(resp_tbl)
        })
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    host_tbl
        .set("http", http_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

fn mount_json_decode_fn(
    lua: &Lua,
    host_tbl: &Table,
    config: &SandboxConfig,
) -> Result<(), SandboxError> {
    let max_depth = config.max_output_depth;
    let max_nodes = config.max_output_nodes;
    let decode_fn = lua
        .create_function(move |lua, raw: String| -> mlua::Result<Value> {
            if raw.len() > MAX_JSON_INPUT_BYTES {
                return Err(mlua::Error::external(SandboxError::Runtime(format!(
                    "JSON input exceeds {MAX_JSON_INPUT_BYTES} byte limit"
                ))));
            }
            let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                mlua::Error::external(SandboxError::Runtime(format!("invalid JSON: {e}")))
            })?;
            let mut nodes = 0usize;
            json_to_mlua(lua, &parsed, 0, max_depth, max_nodes, &mut nodes)
                .map_err(mlua::Error::external)
        })
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    host_tbl
        .set("json_decode", decode_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

fn mount_layout_tbl(lua: &Lua, host_tbl: &Table) -> Result<(), SandboxError> {
    let layout_tbl = lua
        .create_table()
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    let list_fn = lua
        .create_function(|lua, ()| -> mlua::Result<Table> {
            let tbl = lua.create_table()?;
            for (idx, name) in builtin_profile_names().into_iter().enumerate() {
                tbl.set(idx + 1, name)?;
            }
            Ok(tbl)
        })
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    layout_tbl
        .set("list", list_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    let describe_fn = lua
        .create_function(|lua, name: String| -> mlua::Result<Value> {
            match describe_builtin_profile(&name) {
                Some(desc) => lua_value_to_mlua(lua, &desc).map_err(mlua::Error::external),
                None => Ok(Value::Nil),
            }
        })
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    layout_tbl
        .set("describe", describe_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    let frozen_layout = freeze_table(lua, &layout_tbl)?;
    host_tbl
        .set("layout", frozen_layout)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

fn json_to_mlua(
    lua: &Lua,
    val: &serde_json::Value,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
    nodes: &mut usize,
) -> Result<Value, SandboxError> {
    if depth > max_depth {
        return Err(SandboxError::OutputDepthExceeded { limit: max_depth });
    }
    *nodes += 1;
    if *nodes > max_nodes {
        return Err(SandboxError::OutputSizeExceeded { limit: max_nodes });
    }

    match val {
        serde_json::Value::Null => Ok(Value::Nil),
        serde_json::Value::Bool(b) => Ok(Value::Boolean(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Integer(i))
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                Ok(Value::Number(f))
            } else {
                Err(SandboxError::Runtime(
                    "JSON number out of Lua range".to_owned(),
                ))
            }
        }
        serde_json::Value::String(s) => lua
            .create_string(s.as_str())
            .map(Value::String)
            .map_err(|e| SandboxError::Runtime(e.to_string())),
        serde_json::Value::Array(items) => {
            let next_depth = depth + 1;
            if !items.is_empty() && next_depth > max_depth {
                return Err(SandboxError::OutputDepthExceeded { limit: max_depth });
            }
            let tbl = lua
                .create_table()
                .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            for (idx, item) in items.iter().enumerate() {
                let converted = json_to_mlua(lua, item, next_depth, max_depth, max_nodes, nodes)?;
                tbl.set(idx + 1, converted)
                    .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            }
            Ok(Value::Table(tbl))
        }
        serde_json::Value::Object(map) => {
            let next_depth = depth + 1;
            if !map.is_empty() && next_depth > max_depth {
                return Err(SandboxError::OutputDepthExceeded { limit: max_depth });
            }
            let tbl = lua
                .create_table()
                .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            for (k, v) in map {
                let converted = json_to_mlua(lua, v, next_depth, max_depth, max_nodes, nodes)?;
                tbl.set(k.as_str(), converted)
                    .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            }
            Ok(Value::Table(tbl))
        }
    }
}

fn lua_value_to_mlua(lua: &Lua, val: &LuaValue) -> Result<Value, SandboxError> {
    match val {
        LuaValue::Nil => Ok(Value::Nil),
        LuaValue::Bool(b) => Ok(Value::Boolean(*b)),
        LuaValue::Integer(i) => Ok(Value::Integer(*i)),
        LuaValue::Number(n) => Ok(Value::Number(*n)),
        LuaValue::String(s) => lua
            .create_string(s.as_str())
            .map(Value::String)
            .map_err(|e| SandboxError::Runtime(e.to_string())),
        LuaValue::Array(items) => {
            let tbl = lua
                .create_table()
                .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            for (idx, item) in items.iter().enumerate() {
                tbl.set(idx + 1, lua_value_to_mlua(lua, item)?)
                    .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            }
            Ok(Value::Table(freeze_table(lua, &tbl)?))
        }
        LuaValue::Map(map) => {
            let tbl = lua
                .create_table()
                .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            for (k, v) in map {
                tbl.set(k.as_str(), lua_value_to_mlua(lua, v)?)
                    .map_err(|e| SandboxError::Runtime(e.to_string()))?;
            }
            Ok(Value::Table(freeze_table(lua, &tbl)?))
        }
    }
}

fn mount_url_encode_fn(lua: &Lua, host_tbl: &Table) -> Result<(), SandboxError> {
    let encode_fn = lua
        .create_function(|_, raw: String| -> mlua::Result<String> {
            if raw.len() > MAX_URL_ENCODE_INPUT_BYTES {
                return Err(mlua::Error::external(SandboxError::Runtime(format!(
                    "url_encode input exceeds {MAX_URL_ENCODE_INPUT_BYTES} byte limit"
                ))));
            }
            let mut out = String::with_capacity(raw.len());
            for &b in raw.as_bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(char::from(b));
                } else {
                    let _ = write!(out, "%{b:02X}");
                }
            }
            Ok(out)
        })
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;

    host_tbl
        .set("url_encode", encode_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

fn mount_params_tbl(
    lua: &Lua,
    host_tbl: &Table,
    params: &BTreeMap<String, LuaValue>,
) -> Result<(), SandboxError> {
    let params_tbl = lua
        .create_table()
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    for (k, v) in params {
        params_tbl
            .set(k.as_str(), lua_value_to_mlua(lua, v)?)
            .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    }
    let frozen_params = freeze_table(lua, &params_tbl)?;
    host_tbl
        .set("params", frozen_params)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(())
}

#[cfg(feature = "luau")]
#[allow(clippy::unnecessary_wraps)]
fn freeze_table(_lua: &Lua, table: &Table) -> Result<Table, SandboxError> {
    table.set_readonly(true);
    Ok(table.clone())
}

#[cfg(not(feature = "luau"))]
fn freeze_table(lua: &Lua, table: &Table) -> Result<Table, SandboxError> {
    let deny = lua
        .create_function(
            |_, (_tbl, _k, _v): (Table, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::runtime(
                    "attempt to modify a read-only sandbox table",
                ))
            },
        )
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    let real_len = table.clone();
    let len_fn = lua
        .create_function(move |_, _tbl: Table| -> mlua::Result<usize> { Ok(real_len.raw_len()) })
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    let next_fn: mlua::Function = lua
        .globals()
        .get("next")
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    let real_pairs = table.clone();
    let pairs_fn = lua
        .create_function(
            move |lua, proxy_tbl: Table| -> mlua::Result<(mlua::Function, Table, Value)> {
                let iter_next = next_fn.clone();
                let iter_table = real_pairs.clone();
                let iter = lua.create_function(
                    move |_, (_state, prev_key): (Value, Value)| -> mlua::Result<(Value, Value)> {
                        iter_next.call::<(Value, Value)>((iter_table.clone(), prev_key))
                    },
                )?;
                Ok((iter, proxy_tbl, Value::Nil))
            },
        )
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    let proxy = lua
        .create_table()
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    let mt = lua
        .create_table()
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    mt.set("__index", table.clone())
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    mt.set("__newindex", deny)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    mt.set("__len", len_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    mt.set("__pairs", pairs_fn)
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    mt.set("__metatable", "locked")
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    proxy
        .set_metatable(Some(mt))
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(proxy)
}
