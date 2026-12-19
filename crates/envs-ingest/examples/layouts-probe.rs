// Differential probe for tools/layouts: reads one request per line on stdin and prints one JSON
// line per request with what envs-ingest makes of it. Every input field is hex, so any byte
// survives the line protocol. Test tooling only; the values it sees are fake.
//
//   read <dialect> <input>
//   edit <dialect> <input> <key> <value>
//   expand <stage> <dialect> <inputs> <env> <local folder> <container folder> <id> <windows>
//
// Fields are tab-separated. <inputs> is a comma-separated list, <env> holds name:value pairs
// separated by commas, an absent host field is "-" and <windows> is 0 or 1.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, Write};

use envs_ingest::{Dialect, Document, Expansion, HostContext, ParseError};
use zeroize::Zeroizing;

fn main() {
    if let Err(e) = run() {
        eprintln!("layouts-probe: {e}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("{e}"))?;
        if line.is_empty() {
            continue;
        }
        let reply = handle(&line)?;
        writeln!(out, "{reply}").map_err(|e| format!("{e}"))?;
    }
    out.flush().map_err(|e| format!("{e}"))
}

fn handle(line: &str) -> Result<String, String> {
    let fields: Vec<&str> = line.split('\t').collect();
    match fields.as_slice() {
        ["read", dialect, input] => Ok(read(dialect_named(dialect)?, &unhex(input)?)),
        ["edit", dialect, input, key, value] => Ok(edit(
            dialect_named(dialect)?,
            &unhex(input)?,
            &text(key)?,
            &text(value)?,
        )),
        [
            "expand",
            stage,
            dialect,
            inputs,
            env,
            local,
            container,
            id,
            windows,
        ] => {
            let mut host = HostContext::default();
            host.local_workspace_folder = optional(local)?;
            host.container_workspace_folder = optional(container)?;
            host.devcontainer_id = optional(id)?;
            host.windows = *windows == "1";
            let stage = Expansion::from_name(stage).ok_or_else(|| format!("stage {stage}"))?;
            expand(stage, dialect_named(dialect)?, inputs, env, &host)
        }
        _ => Err(format!("unknown request with {} fields", fields.len())),
    }
}

fn dialect_named(name: &str) -> Result<Dialect, String> {
    Dialect::from_name(name).ok_or_else(|| format!("dialect {name}"))
}

fn unhex(field: &str) -> Result<Vec<u8>, String> {
    if !field.len().is_multiple_of(2) || !field.is_ascii() {
        return Err("malformed hex field".to_owned());
    }
    (0..field.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&field[i..i + 2], 16).map_err(|e| format!("{e}")))
        .collect()
}

fn text(field: &str) -> Result<String, String> {
    String::from_utf8(unhex(field)?).map_err(|e| format!("{e}"))
}

fn optional(field: &str) -> Result<Option<String>, String> {
    if field == "-" {
        Ok(None)
    } else {
        text(field).map(Some)
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn push_json(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 || matches!(c, '\u{7f}' | '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_opt(out: &mut String, s: Option<&str>) {
    match s {
        Some(s) => push_json(out, s),
        None => out.push_str("null"),
    }
}

fn refusal(error: ParseError) -> (u32, &'static str) {
    match error {
        ParseError::NotUtf8 { line } => (line, "not-utf8"),
        ParseError::Refused { line, code } => (line, code.name()),
    }
}

fn read(dialect: Dialect, input: &[u8]) -> String {
    let doc = match dialect.parse(input) {
        Ok(doc) => doc,
        Err(e) => {
            let (line, code) = refusal(e);
            return format!("{{\"ok\":false,\"error\":[{line},\"{code}\"]}}");
        }
    };
    let mut out = String::from("{\"ok\":true,\"roundtrip\":");
    out.push_str(if dialect.print(&doc).as_slice() == input {
        "true"
    } else {
        "false"
    });
    push_values(&mut out, &doc);
    out.push_str(",\"findings\":[");
    for (i, f) in doc.findings().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "[{},\"{}\"]", f.line, f.code.name());
    }
    out.push_str("],\"includes\":[");
    for (i, include) in doc.includes().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "[{},", include.line());
        push_opt(&mut out, include.path());
        let _ = write!(out, ",{}]", include.required());
    }
    push_entries(&mut out, &doc);
    out.push('}');
    out
}

fn push_values(out: &mut String, doc: &Document) {
    out.push_str(",\"values\":[");
    for (i, entry) in doc.resolved().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('[');
        push_json(out, entry.key());
        out.push(',');
        push_json(out, entry.value());
        out.push(']');
    }
    out.push(']');
}

fn push_entries(out: &mut String, doc: &Document) {
    out.push_str("],\"entries\":[");
    for (i, entry) in doc.entries().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('[');
        push_json(out, entry.key());
        let lines = entry.lines();
        let _ = write!(
            out,
            ",{},{},\"{}\",{},",
            lines.first,
            lines.last,
            entry.quote().name(),
            entry.exported()
        );
        push_opt(out, entry.scope());
        out.push(']');
    }
    out.push(']');
}

fn edit(dialect: Dialect, input: &[u8], key: &str, value: &str) -> String {
    let mut doc = match dialect.parse(input) {
        Ok(doc) => doc,
        Err(e) => {
            let (line, code) = refusal(e);
            return format!("{{\"ok\":false,\"error\":[{line},\"{code}\"]}}");
        }
    };
    match doc.set(key, value) {
        Ok(()) => {
            let output = dialect.print(&doc);
            format!("{{\"ok\":true,\"output\":\"{}\"}}", hex(&output))
        }
        Err(e) => {
            let mut out = String::from("{\"ok\":false,\"edit\":");
            push_json(&mut out, &e.to_string());
            out.push('}');
            out
        }
    }
}

fn expand(
    stage: Expansion,
    dialect: Dialect,
    inputs: &str,
    env: &str,
    host: &HostContext,
) -> Result<String, String> {
    let mut docs = Vec::new();
    for input in inputs.split(',').filter(|s| !s.is_empty()) {
        match dialect.parse(&unhex(input)?) {
            Ok(doc) => docs.push(doc),
            Err(e) => {
                let (line, code) = refusal(e);
                return Ok(format!("{{\"ok\":false,\"parse\":[{line},\"{code}\"]}}"));
            }
        }
    }
    let mut vars: HashMap<String, String> = HashMap::new();
    for pair in env.split(',').filter(|s| !s.is_empty()) {
        let (name, value) = pair.split_once(':').ok_or("malformed env pair")?;
        vars.insert(text(name)?, text(value)?);
    }
    let lookup = |name: &str| vars.get(name).map(|v| Zeroizing::new(v.clone()));
    let refs: Vec<&Document> = docs.iter().collect();
    let expanded = match stage.expand_documents(&refs, &lookup, host) {
        Ok(expanded) => expanded,
        Err(e) => {
            let at = e.0;
            return Ok(format!(
                "{{\"ok\":false,\"error\":\"{}\",\"unit\":{},\"entry\":{},\"line\":{}}}",
                at.code.name(),
                at.unit,
                at.entry,
                at.line
            ));
        }
    };
    let mut out = String::from("{\"ok\":true,\"units\":[");
    for (u, doc) in docs.iter().enumerate() {
        if u > 0 {
            out.push(',');
        }
        out.push('[');
        for (i, entry) in doc.entries().iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('[');
            push_json(&mut out, entry.key());
            out.push(',');
            match expanded.value(u, i) {
                Some(value) => push_json(&mut out, value),
                None => out.push_str("null"),
            }
            let _ = write!(out, ",{},", entry.lines().first);
            push_opt(&mut out, entry.scope());
            out.push(']');
        }
        out.push(']');
    }
    out.push_str("],\"findings\":[");
    for (i, f) in expanded.findings().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "[{},{},{},\"{}\"]",
            f.unit,
            f.entry,
            f.line,
            f.code.name()
        );
    }
    out.push_str("]}");
    Ok(out)
}
