use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use envs_lua::{
    LuaValue, Sandbox, SandboxConfig, SandboxError, ScriptDigest, ScriptSource, ScriptTrust,
};

fn eval_trusted(sandbox: &Sandbox, name: &str, code: &str) -> Result<LuaValue, SandboxError> {
    let source = ScriptSource::trust_local(name, code.as_bytes());
    sandbox.eval(&source).map(|out| out.value)
}

#[test]
fn digest_pinning_and_local_trust_policies_hold() {
    let sandbox = Sandbox::with_defaults().expect("sandbox init");
    let code = b"return { answer = 42, ok = true }";
    let digest = ScriptDigest::compute(code);

    let outcome = sandbox
        .eval(&ScriptSource::pinned("pinned.luau", code, digest))
        .expect("matching digest passes");
    assert_eq!(outcome.digest, digest);

    let wrong = ScriptDigest::from_prefixed_hex(
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    )
    .expect("valid hex");

    // Wrong pinned digest is refused even when TrustLocal is set.
    let mismatch = sandbox.eval(&ScriptSource {
        name: "wrong.luau",
        bytes: code,
        expected_digest: Some(wrong),
        trust: ScriptTrust::TrustLocal,
    });
    assert!(matches!(mismatch, Err(SandboxError::DigestMismatch { .. })));

    let unpinned = ScriptSource {
        name: "unpinned.luau",
        bytes: code,
        expected_digest: None,
        trust: ScriptTrust::RequirePin,
    };
    assert_eq!(sandbox.eval(&unpinned), Err(SandboxError::UntrustedScript));

    let trusted = ScriptSource::trust_local("local.luau", code);
    assert!(sandbox.eval(&trusted).is_ok());

    assert_eq!(
        ScriptDigest::from_prefixed_hex("md5:1234"),
        Err(SandboxError::DigestInvalid)
    );
    assert_eq!(
        ScriptDigest::from_prefixed_hex("sha256:abcd"),
        Err(SandboxError::DigestInvalid)
    );
    assert_eq!(
        ScriptDigest::from_prefixed_hex(
            "sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ),
        Err(SandboxError::DigestInvalid)
    );
}

#[test]
fn rejects_oversized_scripts_and_binary_or_bytecode_chunks() {
    let config = SandboxConfig {
        max_script_bytes: 64,
        ..SandboxConfig::default()
    };
    let sandbox = Sandbox::new(config).expect("sandbox init");

    let too_big = "return 1\n".repeat(20);
    assert!(matches!(
        sandbox.eval(&ScriptSource::trust_local("big.luau", too_big.as_bytes())),
        Err(SandboxError::ScriptTooLarge { limit: 64, .. })
    ));

    let lua_bytecode = b"\x1bLuaQ\x00\x01\x04\x04";
    assert_eq!(
        sandbox.eval(&ScriptSource::trust_local("esc.luac", lua_bytecode)),
        Err(SandboxError::BytecodeRejected)
    );

    let luau_binary_header = b"\x04\x01return 1";
    assert_eq!(
        sandbox.eval(&ScriptSource::trust_local("bin.luau", luau_binary_header)),
        Err(SandboxError::BytecodeRejected)
    );

    let embedded_nul = b"return 1\x00";
    assert_eq!(
        sandbox.eval(&ScriptSource::trust_local("nul.luau", embedded_nul)),
        Err(SandboxError::BytecodeRejected)
    );

    let bad_utf8 = b"return '\xff\xfe'";
    assert_eq!(
        sandbox.eval(&ScriptSource::trust_local("utf8.luau", bad_utf8)),
        Err(SandboxError::BytecodeRejected)
    );
}

#[test]
fn dangerous_globals_and_string_dump_are_removed() {
    let sandbox = Sandbox::with_defaults().expect("sandbox init");
    let code = r#"
        return {
            io = type(io),
            os = type(os),
            debug = type(debug),
            package = type(package),
            require = type(require),
            dofile = type(dofile),
            loadfile = type(loadfile),
            collectgarbage = type(collectgarbage),
            load = type(load),
            loadstring = type(loadstring),
            getfenv = type(getfenv),
            setfenv = type(setfenv),
            coroutine = type(coroutine),
            newproxy = type(newproxy),
            gcinfo = type(gcinfo),
            rawset = type(rawset),
            print = type(print),
            warn = type(warn),
            string_dump = type(string.dump),
            string_find = type(string.find),
            string_match = type(string.match),
            string_gmatch = type(string.gmatch),
            string_gsub = type(string.gsub),
            math_random = type(math.random),
            math_randomseed = type(math.randomseed),
            safe_upper = string.upper("envs"),
            safe_sqrt = math.floor(math.sqrt(16)),
            utf8_len = utf8.len("hello"),
        }
    "#;

    let LuaValue::Map(map) = eval_trusted(&sandbox, "globals.luau", code).expect("eval") else {
        panic!("expected map");
    };

    for absent in [
        "io",
        "os",
        "debug",
        "package",
        "require",
        "dofile",
        "loadfile",
        "collectgarbage",
        "load",
        "loadstring",
        "getfenv",
        "setfenv",
        "coroutine",
        "newproxy",
        "gcinfo",
        "rawset",
        "print",
        "warn",
        "string_dump",
        "string_find",
        "string_match",
        "string_gmatch",
        "string_gsub",
        "math_random",
        "math_randomseed",
    ] {
        assert_eq!(
            map.get(absent),
            Some(&LuaValue::String("nil".to_owned())),
            "{absent} must be nil"
        );
    }
    assert_eq!(
        map.get("safe_upper"),
        Some(&LuaValue::String("ENVS".to_owned()))
    );
    assert_eq!(map.get("safe_sqrt"), Some(&LuaValue::Integer(4)));
    assert_eq!(map.get("utf8_len"), Some(&LuaValue::Integer(5)));
}

#[test]
fn stdlib_and_globals_are_immutable_and_chunks_do_not_leak_state() {
    let sandbox = Sandbox::with_defaults().expect("sandbox init");

    // Mutating string stdlib must fail cleanly.
    let mutate_stdlib = eval_trusted(&sandbox, "mutate_stdlib.luau", "string.sub = nil; return 1");
    assert!(
        matches!(mutate_stdlib, Err(SandboxError::Runtime(_))),
        "expected runtime error mutating stdlib, got {mutate_stdlib:?}"
    );

    // Mutating _G must fail cleanly (or stay unobservable outside).
    let mutate_g = eval_trusted(&sandbox, "mutate_g.luau", "_G.evil = 'yes'; return _G.evil");
    assert!(
        matches!(mutate_g, Err(SandboxError::Runtime(_))),
        "expected runtime error mutating _G, got {mutate_g:?}"
    );

    // Chunk A sets a global in its isolated chunk env; Chunk B must not see it.
    let chunk_a = eval_trusted(
        &sandbox,
        "chunk_a.luau",
        "leaked_secret = 'should_not_persist'; return leaked_secret",
    )
    .expect("chunk A runs in its own env");
    assert_eq!(chunk_a, LuaValue::String("should_not_persist".to_owned()));

    let chunk_b = eval_trusted(&sandbox, "chunk_b.luau", "return leaked_secret == nil")
        .expect("chunk B stays clean");
    assert_eq!(chunk_b, LuaValue::Bool(true));

    // Verify _G.leaked_secret is also nil.
    let check_g = eval_trusted(&sandbox, "check_g.luau", "return _G.leaked_secret == nil")
        .expect("_G remains clean");
    assert_eq!(check_g, LuaValue::Bool(true));
}

#[test]
fn infinite_loops_abort_on_instruction_or_time_budget_even_under_pcall() {
    let config = SandboxConfig {
        max_instructions: 10_000,
        max_duration: Duration::from_millis(250),
        ..SandboxConfig::default()
    };
    let sandbox = Sandbox::new(config).expect("sandbox init");

    let start = Instant::now();
    let err = eval_trusted(&sandbox, "spin.luau", "while true do end")
        .expect_err("infinite loop must abort");
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        err,
        SandboxError::InstructionLimitExceeded { .. } | SandboxError::TimeLimitExceeded { .. }
    ));

    // Ensure untrusted pcall cannot swallow or bypass budget exhaustion.
    let pcall_err = eval_trusted(
        &sandbox,
        "pcall_spin.luau",
        "pcall(function() while true do end end); return 'escaped'",
    )
    .expect_err("pcall infinite loop must still abort");
    assert!(matches!(
        pcall_err,
        SandboxError::InstructionLimitExceeded { .. } | SandboxError::TimeLimitExceeded { .. }
    ));

    // Sandbox stays usable with fresh budget on subsequent calls.
    let recovered = eval_trusted(&sandbox, "after_spin.luau", "return 1 + 2")
        .expect("fresh budget succeeds after abort");
    assert_eq!(recovered, LuaValue::Integer(3));
}

#[test]
fn memory_bomb_is_stopped_and_vm_recovers() {
    let config = SandboxConfig {
        memory_limit_bytes: 2 * 1024 * 1024,
        max_instructions: 5_000_000,
        max_duration: Duration::from_secs(2),
        ..SandboxConfig::default()
    };
    let sandbox = Sandbox::new(config).expect("sandbox init");

    let err = eval_trusted(
        &sandbox,
        "oom.luau",
        r#"
            local t = {}
            local s = string.rep("A", 1024)
            for i = 1, 100000 do
                t[i] = s .. tostring(i)
            end
            return #t
        "#,
    )
    .expect_err("memory bomb must hit heap cap");
    assert_eq!(err, SandboxError::MemoryLimitExceeded);

    // Subsequent small evaluation still succeeds after GC cleanup.
    let small = eval_trusted(&sandbox, "small.luau", "return 'ok'").expect("VM recovers after OOM");
    assert_eq!(small, LuaValue::String("ok".to_owned()));
}

#[test]
fn cyclic_and_oversized_return_values_are_rejected() {
    let config = SandboxConfig {
        max_output_depth: 8,
        max_output_nodes: 100,
        ..SandboxConfig::default()
    };
    let sandbox = Sandbox::new(config).expect("sandbox init");

    let cyclic = eval_trusted(&sandbox, "cycle.luau", "local a = {}; a.self = a; return a");
    assert_eq!(cyclic, Err(SandboxError::OutputDepthExceeded { limit: 8 }));

    let huge = eval_trusted(
        &sandbox,
        "huge_out.luau",
        "local t = {}; for i = 1, 500 do t[i] = i end; return t",
    );
    assert_eq!(huge, Err(SandboxError::OutputSizeExceeded { limit: 100 }));
}

#[test]
fn computes_nested_arrays_and_maps_deterministically() {
    let sandbox = Sandbox::with_defaults().expect("sandbox init");
    let code = r#"
        local files = { ".env", ".env.local", ".env.production" }
        table.insert(files, ".env.production.local")
        return {
            name = "nextjs",
            files = files,
            rank = { first_wins = true, count = #files },
        }
    "#;

    let actual = eval_trusted(&sandbox, "profile.luau", code).expect("profile eval");
    let expected = LuaValue::Map(BTreeMap::from([
        (
            "files".to_owned(),
            LuaValue::Array(vec![
                LuaValue::String(".env".to_owned()),
                LuaValue::String(".env.local".to_owned()),
                LuaValue::String(".env.production".to_owned()),
                LuaValue::String(".env.production.local".to_owned()),
            ]),
        ),
        ("name".to_owned(), LuaValue::String("nextjs".to_owned())),
        (
            "rank".to_owned(),
            LuaValue::Map(BTreeMap::from([
                ("count".to_owned(), LuaValue::Integer(4)),
                ("first_wins".to_owned(), LuaValue::Bool(true)),
            ])),
        ),
    ]));
    assert_eq!(
        expected, actual,
        "computed profile structure matches expected deterministic map"
    );
}

#[test]
fn gc_finalizers_cannot_escape_or_hang_and_rawset_cannot_bypass_proxies() {
    let config = SandboxConfig {
        max_instructions: 10_000,
        max_duration: Duration::from_millis(250),
        ..SandboxConfig::default()
    };
    let sandbox = Sandbox::new(config).expect("sandbox init");

    // In Lua 5.4, attaching __gc at setmetatable time is refused immediately;
    // in Luau, tables do not run user __gc finalizers.
    let direct_gc = eval_trusted(
        &sandbox,
        "direct_gc.luau",
        "local t = setmetatable({}, { __gc = function() while true do end end }); return 1",
    );
    #[cfg(not(feature = "luau"))]
    assert!(
        matches!(direct_gc, Err(SandboxError::Runtime(_))),
        "lua54 must refuse __gc metamethod, got {direct_gc:?}"
    );
    #[cfg(feature = "luau")]
    assert_eq!(direct_gc, Ok(LuaValue::Integer(1)));

    // Adding __gc after setmetatable must not trigger finalization on GC or Drop.
    let delayed_gc = eval_trusted(
        &sandbox,
        "delayed_gc.luau",
        "local mt = {}; setmetatable({}, mt); mt.__gc = function() while true do end end; return 1",
    );
    assert_eq!(delayed_gc, Ok(LuaValue::Integer(1)));

    // Attempt rawset bypass (removed in lua54; VM-enforced read-only in luau).
    let rawset_g = eval_trusted(
        &sandbox,
        "rawset_g.luau",
        "rawset(_G, 'pwn', 1); return _G.pwn",
    );
    assert!(matches!(rawset_g, Err(SandboxError::Runtime(_))));
    assert_eq!(
        eval_trusted(&sandbox, "check_pwn.luau", "return _G.pwn == nil"),
        Ok(LuaValue::Bool(true))
    );
}

#[test]
fn non_finite_numbers_duplicate_keys_and_nul_names_are_rejected() {
    let config = SandboxConfig {
        max_output_depth: 1,
        ..SandboxConfig::default()
    };
    let sandbox = Sandbox::new(config).expect("sandbox init");

    assert!(matches!(
        eval_trusted(&sandbox, "nan.luau", "return 0 / 0"),
        Err(SandboxError::Runtime(_))
    ));
    assert!(matches!(
        eval_trusted(&sandbox, "inf.luau", "return 1 / 0"),
        Err(SandboxError::Runtime(_))
    ));
    assert!(matches!(
        eval_trusted(
            &sandbox,
            "dup_key.luau",
            "return { [1] = 'int', ['1'] = 'str' }",
        ),
        Err(SandboxError::Runtime(_))
    ));

    // Empty table at max_output_depth == 1 passes, while non-empty child table at depth 2 fails.
    assert_eq!(
        eval_trusted(&sandbox, "empty_ok.luau", "return {}"),
        Ok(LuaValue::Map(BTreeMap::new()))
    );
    assert_eq!(
        eval_trusted(&sandbox, "nested_fail.luau", "return { { 1 } }"),
        Err(SandboxError::OutputDepthExceeded { limit: 1 })
    );

    // ScriptSource Debug must not dump raw script contents; NUL in script name must fail cleanly.
    let secret_script = b"return 'super_secret_token_bytes'";
    let src = ScriptSource::trust_local("redacted.luau", secret_script);
    let dbg = format!("{src:?}");
    assert!(!dbg.contains("super_secret_token_bytes"));
    assert!(dbg.contains("bytes_len"));

    let bad_name = ScriptSource::trust_local("bad\0name.luau", b"return 1");
    assert!(matches!(
        sandbox.eval(&bad_name),
        Err(SandboxError::Syntax(_))
    ));
}
