//! Parsing stays linear: shapes that made the regex walk quadratic parse quickly. A release
//! build parses a megabyte; a debug build, about four times slower, a quarter of one. The
//! bound is loose for loaded CI machines; the old scanner took 89 s at 256 KB.

use std::time::{Duration, Instant};

use envs_ingest::Dialect;

const SIZE: usize = if cfg!(debug_assertions) {
    1 << 18
} else {
    1 << 20
};
const BOUND: Duration = Duration::from_secs(2);

fn repeat(head: &str, unit: &str, tail: &str) -> String {
    let mut out = String::with_capacity(SIZE + head.len() + tail.len() + unit.len());
    out.push_str(head);
    while out.len() < SIZE {
        out.push_str(unit);
    }
    out.push_str(tail);
    out
}

fn shapes() -> Vec<(&'static str, String)> {
    vec![
        ("blank lines then junk", repeat("", "\n", "!")),
        ("space lines", repeat("", " \n", "")),
        ("quote openers", repeat("A=", "'a\n", "")),
        (
            "quote openers across U+2028",
            repeat("A=", "'a\u{2028}", ""),
        ),
        ("escaped quotes", repeat("A='", "\\'", "x")),
        ("unclosed quote lines", repeat("", "A='x\n", "")),
        ("separators without values", repeat("", "A:\n", "")),
        ("keys without separators", repeat("", "A \n", "")),
        ("open brackets", repeat("", "[{", "")),
        ("command substitutions", repeat("A=", "$(", "")),
    ]
}

#[test]
fn large_inputs_parse_in_linear_time() {
    let mut report = Vec::new();
    for (name, input) in shapes() {
        for dialect in Dialect::ALL {
            let started = Instant::now();
            let parsed = dialect.parse(input.as_bytes());
            let took = started.elapsed();
            // A strict dialect may refuse a shape; it still has to decide quickly.
            if let Ok(doc) = parsed {
                assert_eq!(doc.to_bytes().len(), input.len());
            }
            report.push(format!("{dialect:?} {name}: {took:?}"));
            assert!(took < BOUND, "{dialect:?} {name} took {took:?}");
        }
    }
    println!("{}", report.join("\n"));
}

/// Shapes each strict dialect accepts, so the bound holds on the paths that read values.
fn accepted_shapes() -> Vec<(Dialect, &'static str, String)> {
    vec![
        (
            Dialect::Compose,
            "templates with defaults",
            repeat("A=", "${B:-x}", "\n"),
        ),
        (
            Dialect::Compose,
            "escaped quotes",
            repeat("A='", "\\'", "'\n"),
        ),
        (
            Dialect::ComposeRaw,
            "long lines",
            repeat("", &format!("A={}\n", "x".repeat(4000)), ""),
        ),
        (
            Dialect::DirenvDotenv,
            "quotes and hashes",
            repeat("A='", "#'", "x\n"),
        ),
        (
            Dialect::DirenvDotenv,
            "spaced quotes",
            repeat("A='", " '", "\n"),
        ),
        (
            Dialect::DirenvDotenv,
            "multi-line value",
            repeat("A='", "x\n", "'\n"),
        ),
        // One systemd assignment may not pass 128 KiB, so these shapes repeat short ones.
        (
            Dialect::Systemd,
            "joined parts",
            repeat("", "A='a' \"b\"c d\n", ""),
        ),
        (
            Dialect::Systemd,
            "continued lines",
            repeat("", "A=a\\\nb\n", ""),
        ),
        (
            Dialect::EnvrcLiteral,
            "plain exports",
            repeat("", "export A=x/y:z\n", ""),
        ),
        (
            Dialect::EnvrcLiteral,
            "escaped quotes",
            repeat("export A='", "a'\\''", "'\n"),
        ),
        (
            Dialect::EnvrcLiteral,
            "multi-line value",
            repeat("export A='", "x\n", "'\n"),
        ),
        (
            Dialect::EnvrcLiteral,
            "unreadable lines",
            repeat("", "B=$(x) && y\n", "export A=1\n"),
        ),
        (
            Dialect::DevcontainerJson,
            "many members",
            repeat(
                "{\"containerEnv\": {",
                "\"K\": \"v\\n\\u00e9\", ",
                "\"A\": \"1\"}}",
            ),
        ),
        (
            Dialect::DevcontainerJson,
            "comments",
            repeat("{\"remoteEnv\": {\"A\": \"1\"", " /* c */ // c\n", "}}"),
        ),
        (
            Dialect::DevcontainerJson,
            "long string",
            repeat("{\"containerEnv\": {\"A\": \"", "\\\\x", "\"}}"),
        ),
    ]
}

#[test]
fn strict_dialects_accept_large_shapes_in_linear_time() {
    let mut report = Vec::new();
    for (dialect, name, input) in accepted_shapes() {
        let started = Instant::now();
        let doc = dialect.parse(input.as_bytes());
        let took = started.elapsed();
        let doc = doc.unwrap_or_else(|e| panic!("{dialect:?} {name}: {e}"));
        assert_eq!(doc.to_bytes().len(), input.len());
        assert!(doc.get("A").is_some(), "{dialect:?} {name}");
        report.push(format!("{dialect:?} {name}: {took:?}"));
        assert!(took < BOUND, "{dialect:?} {name} took {took:?}");
    }
    println!("{}", report.join("\n"));
}

#[test]
fn removing_a_key_repeated_on_every_other_line_stays_linear() {
    let mut report = Vec::new();
    for dialect in Dialect::ALL {
        // A strict dialect refuses the junk line, so a comment stands in for it there.
        let junk = repeat("", "A=1\n!!!\n", "");
        let input = match dialect {
            Dialect::EnvrcLiteral => repeat("", "export A=1\n!!!\n", ""),
            Dialect::DevcontainerJson => repeat(
                "{\"containerEnv\": {",
                "\"A\": \"1\",\n// c\n",
                "\"B\": \"2\"}}",
            ),
            _ if dialect.parse(junk.as_bytes()).is_ok() => junk,
            _ => repeat("", "A=1\n# c\n", ""),
        };
        let mut doc = dialect.parse(input.as_bytes()).expect("parse");
        let started = Instant::now();
        assert_eq!(doc.remove("A"), Ok(true), "{dialect:?}");
        let took = started.elapsed();
        report.push(format!("{dialect:?} remove: {took:?}"));
        assert!(took < BOUND, "{dialect:?} remove took {took:?}");
    }
    println!("{}", report.join("\n"));
}
