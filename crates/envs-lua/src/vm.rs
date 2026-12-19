use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(not(feature = "luau"))]
use mlua::HookTriggers;
use mlua::chunk::ChunkMode;
use mlua::{Lua, LuaOptions, StdLib, Table, Value, VmState};

use crate::config::SandboxConfig;
use crate::digest::{ScriptDigest, ScriptSource, verify_script};
use crate::error::SandboxError;
use crate::value::{LuaValue, from_mlua};

const DANGEROUS_GLOBALS: &[&str] = &[
    "io",
    "os",
    "debug",
    "package",
    "coroutine",
    "require",
    "dofile",
    "loadfile",
    "collectgarbage",
    "load",
    "loadstring",
    "newproxy",
    "setfenv",
    "getfenv",
    "gcinfo",
    "rawset",
    "print",
    "warn",
];

const INTERRUPT_SENTINEL: &str = "__envs_lua_budget_exceeded__";
const TRIP_NONE: u8 = 0;
const TRIP_INSTRUCTION: u8 = 1;
const TRIP_TIME: u8 = 2;

struct ExecutionBudget {
    active: AtomicBool,
    tripped: AtomicU8,
    ticks: AtomicU64,
    max_ticks: u64,
    max_duration: Duration,
    started_at: Mutex<Instant>,
}

impl ExecutionBudget {
    fn new(max_ticks: u64, max_duration: Duration) -> Self {
        Self {
            active: AtomicBool::new(false),
            tripped: AtomicU8::new(TRIP_NONE),
            ticks: AtomicU64::new(0),
            max_ticks,
            max_duration,
            started_at: Mutex::new(Instant::now()),
        }
    }

    fn begin(&self) {
        self.ticks.store(0, Ordering::Relaxed);
        self.tripped.store(TRIP_NONE, Ordering::SeqCst);
        if let Ok(mut guard) = self.started_at.lock() {
            *guard = Instant::now();
        }
        self.active.store(true, Ordering::SeqCst);
    }

    fn end(&self) -> u8 {
        self.active.store(false, Ordering::SeqCst);
        self.tripped.load(Ordering::SeqCst)
    }

    fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst) != TRIP_NONE
    }

    fn check(&self, tick_weight: u64) -> mlua::Result<VmState> {
        if !self.active.load(Ordering::Relaxed) {
            return Ok(VmState::Continue);
        }
        let prev_trip = self.tripped.load(Ordering::Relaxed);
        if prev_trip != TRIP_NONE {
            return Err(mlua::Error::runtime(INTERRUPT_SENTINEL));
        }

        let count = self.ticks.fetch_add(tick_weight, Ordering::Relaxed) + tick_weight;
        if count > self.max_ticks {
            self.tripped.store(TRIP_INSTRUCTION, Ordering::SeqCst);
            return Err(mlua::Error::runtime(INTERRUPT_SENTINEL));
        }

        if let Ok(guard) = self.started_at.try_lock()
            && guard.elapsed() > self.max_duration
        {
            self.tripped.store(TRIP_TIME, Ordering::SeqCst);
            return Err(mlua::Error::runtime(INTERRUPT_SENTINEL));
        }

        Ok(VmState::Continue)
    }
}

/// Result of executing a verified script inside [`Sandbox`].
#[derive(Clone, Debug, PartialEq)]
pub struct EvalOutcome {
    pub value: LuaValue,
    pub digest: ScriptDigest,
}

/// Isolated Luau (or Lua 5.4 fallback) virtual machine for running connector and layout scripts.
pub struct Sandbox {
    lua: Lua,
    config: SandboxConfig,
    budget: Arc<ExecutionBudget>,
}

impl Sandbox {
    /// Creates a new sandboxed VM configured with [`SandboxConfig::default()`].
    ///
    /// # Errors
    /// Returns [`SandboxError::Init`] if VM initialization fails.
    pub fn with_defaults() -> Result<Self, SandboxError> {
        Self::new(SandboxConfig::default())
    }

    /// Creates a new sandboxed VM enforcing the supplied resource limits.
    ///
    /// # Errors
    /// Returns [`SandboxError::Init`] if stdlib hardening or VM limits cannot be applied.
    pub fn new(config: SandboxConfig) -> Result<Self, SandboxError> {
        let lua = Lua::new_with(allowed_libs(), LuaOptions::default())
            .map_err(|e| SandboxError::Init(e.to_string()))?;

        harden_globals(&lua)?;

        #[cfg(feature = "luau")]
        lua.sandbox(true)
            .map_err(|e| SandboxError::Init(e.to_string()))?;

        #[cfg(not(feature = "luau"))]
        freeze_globals_lua54(&lua)?;

        let budget = Arc::new(ExecutionBudget::new(
            config.max_instructions,
            config.max_duration,
        ));
        install_interrupt(&lua, &budget)?;

        lua.set_memory_limit(config.memory_limit_bytes)
            .map_err(|e| SandboxError::Init(e.to_string()))?;

        Ok(Self {
            lua,
            config,
            budget,
        })
    }

    /// Returns the configuration enforced by this sandbox.
    #[must_use]
    pub const fn config(&self) -> &SandboxConfig {
        &self.config
    }

    /// Verifies and evaluates a script inside an isolated per-invocation environment.
    ///
    /// # Errors
    /// Returns a [`SandboxError`] if digest verification, bytecode checks, isolation invariants,
    /// execution limits, or bounded return conversion fail.
    pub fn eval(&self, script: &ScriptSource<'_>) -> Result<EvalOutcome, SandboxError> {
        if script.name.as_bytes().contains(&0) {
            return Err(SandboxError::Syntax(
                "script name contains NUL byte".to_owned(),
            ));
        }
        let (text, digest) = verify_script(script, self.config.max_script_bytes)?;
        let env = create_isolated_env(&self.lua)?;

        let chunk = self
            .lua
            .load(text)
            .set_name(script.name)
            .set_mode(ChunkMode::Text)
            .set_environment(env);

        let func = chunk.into_function().map_err(map_load_error)?;

        self.budget.begin();
        let call_result = func.call::<Value>(());
        let converted = match call_result {
            Ok(value) => {
                if self.budget.is_tripped() {
                    drop(value);
                    let _ = self.lua.gc_collect();
                    let tripped = self.budget.end();
                    return Err(map_trip_error(tripped, &self.config));
                }
                let res = from_mlua(
                    &value,
                    self.config.max_output_depth,
                    self.config.max_output_nodes,
                );
                drop(value);
                let _ = self.lua.gc_collect();
                let tripped = self.budget.end();
                if tripped != TRIP_NONE {
                    return Err(map_trip_error(tripped, &self.config));
                }
                res?
            }
            Err(err) => {
                let _ = self.lua.gc_collect();
                let tripped = self.budget.end();
                return Err(map_runtime_error(&err, tripped, &self.config));
            }
        };

        Ok(EvalOutcome {
            value: converted,
            digest,
        })
    }
}

impl fmt::Debug for Sandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sandbox")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn allowed_libs() -> StdLib {
    #[cfg(feature = "luau")]
    {
        StdLib::MATH | StdLib::STRING | StdLib::TABLE | StdLib::UTF8 | StdLib::BIT | StdLib::BUFFER
    }
    #[cfg(not(feature = "luau"))]
    {
        StdLib::MATH | StdLib::STRING | StdLib::TABLE | StdLib::UTF8
    }
}

fn harden_globals(lua: &Lua) -> Result<(), SandboxError> {
    let globals = lua.globals();
    for name in DANGEROUS_GLOBALS {
        globals
            .set(*name, Value::Nil)
            .map_err(|e| SandboxError::Init(e.to_string()))?;
    }

    if let Ok(string_tbl) = globals.get::<Table>("string") {
        // Strip dump and backtracking pattern operations (C-level ReDoS bypasses VM interrupts).
        for member in ["dump", "find", "match", "gmatch", "gsub"] {
            string_tbl
                .set(member, Value::Nil)
                .map_err(|e| SandboxError::Init(e.to_string()))?;
        }
    }

    if let Ok(math_tbl) = globals.get::<Table>("math") {
        for member in ["random", "randomseed"] {
            math_tbl
                .set(member, Value::Nil)
                .map_err(|e| SandboxError::Init(e.to_string()))?;
        }
    }

    Ok(())
}

#[cfg(not(feature = "luau"))]
fn freeze_globals_lua54(lua: &Lua) -> Result<(), SandboxError> {
    let globals = lua.globals();
    let deny = lua
        .create_function(
            |_, (_tbl, _k, _v): (Table, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::runtime(
                    "attempt to modify a read-only sandbox table",
                ))
            },
        )
        .map_err(|e| SandboxError::Init(e.to_string()))?;

    for tbl_name in ["math", "string", "table", "utf8"] {
        if let Ok(real) = globals.get::<Table>(tbl_name) {
            let proxy = readonly_proxy(lua, &real, &deny)?;
            if tbl_name == "string"
                && let Ok(str_mt) = lua.load("return getmetatable('')").eval::<Table>()
            {
                str_mt
                    .set("__index", proxy.clone())
                    .map_err(|e| SandboxError::Init(e.to_string()))?;
                str_mt
                    .set("__newindex", deny.clone())
                    .map_err(|e| SandboxError::Init(e.to_string()))?;
                str_mt
                    .set("__metatable", "locked")
                    .map_err(|e| SandboxError::Init(e.to_string()))?;
            }
            globals
                .set(tbl_name, proxy)
                .map_err(|e| SandboxError::Init(e.to_string()))?;
        }
    }

    if let Ok(orig_setmetatable) = globals.get::<mlua::Function>("setmetatable") {
        let wrapped = lua
            .create_function(
                move |_, (tbl, mt): (Table, Option<Table>)| -> mlua::Result<Table> {
                    if let Some(ref mt_tbl) = mt {
                        let gc = mt_tbl.raw_get::<Value>("__gc")?;
                        if !gc.is_nil() {
                            return Err(mlua::Error::runtime(
                                "__gc metamethod is forbidden in sandbox",
                            ));
                        }
                    }
                    orig_setmetatable.call((tbl, mt))
                },
            )
            .map_err(|e| SandboxError::Init(e.to_string()))?;
        globals
            .set("setmetatable", wrapped)
            .map_err(|e| SandboxError::Init(e.to_string()))?;
    }

    let g_proxy = readonly_proxy(lua, &globals, &deny)?;
    globals
        .set("_G", g_proxy)
        .map_err(|e| SandboxError::Init(e.to_string()))?;
    Ok(())
}

#[cfg(not(feature = "luau"))]
fn readonly_proxy(lua: &Lua, real: &Table, deny: &mlua::Function) -> Result<Table, SandboxError> {
    let proxy = lua
        .create_table()
        .map_err(|e| SandboxError::Init(e.to_string()))?;
    let mt = lua
        .create_table()
        .map_err(|e| SandboxError::Init(e.to_string()))?;
    mt.set("__index", real.clone())
        .map_err(|e| SandboxError::Init(e.to_string()))?;
    mt.set("__newindex", deny.clone())
        .map_err(|e| SandboxError::Init(e.to_string()))?;
    mt.set("__metatable", "locked")
        .map_err(|e| SandboxError::Init(e.to_string()))?;
    proxy
        .set_metatable(Some(mt))
        .map_err(|e| SandboxError::Init(e.to_string()))?;
    Ok(proxy)
}

fn create_isolated_env(lua: &Lua) -> Result<Table, SandboxError> {
    let env = lua
        .create_table()
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    let mt = lua
        .create_table()
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    mt.set("__index", lua.globals())
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    mt.set("__metatable", "locked")
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    env.set_metatable(Some(mt))
        .map_err(|e| SandboxError::Runtime(e.to_string()))?;
    Ok(env)
}

#[cfg(feature = "luau")]
#[allow(clippy::unnecessary_wraps)]
fn install_interrupt(lua: &Lua, budget: &Arc<ExecutionBudget>) -> Result<(), SandboxError> {
    let shared = Arc::clone(budget);
    lua.set_interrupt(move |_| shared.check(1));
    Ok(())
}

#[cfg(not(feature = "luau"))]
fn install_interrupt(lua: &Lua, budget: &Arc<ExecutionBudget>) -> Result<(), SandboxError> {
    const STEP: u32 = 1024;
    let shared = Arc::clone(budget);
    let triggers = HookTriggers {
        every_nth_instruction: Some(STEP),
        ..HookTriggers::default()
    };
    lua.set_hook(triggers, move |_, _| shared.check(u64::from(STEP)))
        .map_err(|e| SandboxError::Init(e.to_string()))
}

fn map_load_error(err: mlua::Error) -> SandboxError {
    match err {
        mlua::Error::MemoryError(_) => SandboxError::MemoryLimitExceeded,
        mlua::Error::SyntaxError { message, .. } => SandboxError::Syntax(message),
        other => SandboxError::Syntax(other.to_string()),
    }
}

fn map_runtime_error(err: &mlua::Error, tripped: u8, config: &SandboxConfig) -> SandboxError {
    if tripped != TRIP_NONE {
        return map_trip_error(tripped, config);
    }
    match err {
        mlua::Error::MemoryError(_) => SandboxError::MemoryLimitExceeded,
        mlua::Error::SyntaxError { message, .. } => SandboxError::Syntax(message.clone()),
        other => SandboxError::Runtime(other.to_string()),
    }
}

fn map_trip_error(tripped: u8, config: &SandboxConfig) -> SandboxError {
    match tripped {
        TRIP_INSTRUCTION => SandboxError::InstructionLimitExceeded {
            limit: config.max_instructions,
        },
        TRIP_TIME => SandboxError::TimeLimitExceeded {
            limit_ms: u64::try_from(config.max_duration.as_millis()).unwrap_or(u64::MAX),
        },
        _ => SandboxError::Runtime("sandbox interrupt tripped".to_owned()),
    }
}
