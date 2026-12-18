//! The expansion corpus: each stage reads each case as its reference did at its pinned
//! version, and stays fast on inputs the references loop or recurse on. All values are fake.

mod common;

use std::collections::HashMap;
use std::fs;
use std::time::{Duration, Instant};

use common::{Json, corpus_dir, parse};
use envs_ingest::{Dialect, Document, Expansion, FindingCode, HostContext};
use zeroize::Zeroizing;

fn text(j: Option<&Json>) -> Option<String> {
    match j {
        None | Some(Json::Null) => None,
        Some(s) => Some(s.str().to_owned()),
    }
}

fn host(case: &Json) -> HostContext {
    let Some(h) = case.get("host") else {
        return HostContext::default();
    };
    let mut out = HostContext::new();
    out.local_workspace_folder = text(h.get("localWorkspaceFolder"));
    out.container_workspace_folder = text(h.get("containerWorkspaceFolder"));
    out.devcontainer_id = text(h.get("devcontainerId"));
    out.windows = h.get("windows").is_some_and(Json::bool);
    if let Some(dirs) = h.get("unitDirectories") {
        out.unit_directories = dirs.arr().iter().map(|d| d.str().to_owned()).collect();
    }
    out
}

fn env(case: &Json) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(Json::Obj(fields)) = case.get("env") {
        for (k, v) in fields {
            out.insert(k.clone(), v.str().to_owned());
        }
    }
    out
}

fn quad(f: &Json) -> String {
    let f = f.arr();
    format!(
        "{} {} {} {}",
        f[0].num(),
        f[1].num(),
        f[2].num(),
        f[3].str()
    )
}

/// Runs one case; returns a description of each mismatch.
fn check(stage: Expansion, name: &str, case: &Json) -> Vec<String> {
    let dialect = Dialect::from_name(case.get("dialect").expect("dialect").str()).expect("dialect");
    let docs: Vec<Document> = case
        .get("inputs")
        .expect("inputs")
        .arr()
        .iter()
        .map(|i| {
            dialect
                .parse(i.str().as_bytes())
                .expect("the dialect reads every input")
        })
        .collect();
    let vars = env(case);
    let lookup = |name: &str| vars.get(name).map(|v| Zeroizing::new(v.clone()));
    let refs: Vec<&Document> = docs.iter().collect();
    let result = stage.expand_documents(&refs, &lookup, &host(case));
    let expanded = match (result, case.get("error")) {
        (Ok(x), None) => x,
        (Err(e), Some(want)) => {
            let a = e.0;
            let got = format!("{} {} {} {}", a.unit, a.entry, a.line, a.code.name());
            if got != quad(want) {
                return vec![format!("{name}: refused {got}, expected {}", quad(want))];
            }
            return Vec::new();
        }
        (Err(e), None) => return vec![format!("{name}: refused: {e}")],
        (Ok(_), Some(want)) => return vec![format!("{name}: accepted, expected {}", quad(want))],
    };
    let mut problems = Vec::new();
    let units = case.get("units").expect("units").arr();
    if units.len() != docs.len() {
        problems.push(format!(
            "{name}: {} units, expected {}",
            docs.len(),
            units.len()
        ));
    }
    for (u, (doc, want)) in docs.iter().zip(units).enumerate() {
        let got: Vec<String> = doc
            .entries()
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let value = expanded.value(u, i).map(|v| v.as_str());
                match e.scope() {
                    Some(scope) => format!("{} {value:?} {scope}", e.key()),
                    None => format!("{} {value:?}", e.key()),
                }
            })
            .collect();
        let want: Vec<String> = want
            .arr()
            .iter()
            .map(|e| {
                let e = e.arr();
                let value = text(e.get(1));
                match e.get(2) {
                    Some(scope) => format!("{} {:?} {}", e[0].str(), value.as_deref(), scope.str()),
                    None => format!("{} {:?}", e[0].str(), value.as_deref()),
                }
            })
            .collect();
        if got != want {
            problems.push(format!("{name}: unit {u} {got:?} != {want:?}"));
        }
    }
    let got: Vec<String> = expanded
        .findings()
        .iter()
        .map(|f| format!("{} {} {} {}", f.unit, f.entry, f.line, f.code.name()))
        .collect();
    let want: Vec<String> = case
        .get("findings")
        .expect("findings")
        .arr()
        .iter()
        .map(quad)
        .collect();
    if got != want {
        problems.push(format!("{name}: findings {got:?} != {want:?}"));
    }
    problems
}

fn run_cases(stage: Expansion) -> usize {
    let dir = corpus_dir().join("expansion").join(stage.name());
    let mut names: Vec<String> = fs::read_dir(&dir)
        .expect("corpus directory")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|e| e == "json")
        })
        .collect();
    names.sort();
    let mut problems = Vec::new();
    for name in &names {
        let case = parse(&fs::read_to_string(dir.join(name)).expect("case"));
        assert_eq!(case.get("stage").map(Json::str), Some(stage.name()));
        let provenance = ["verified", "derived", "reference"]
            .iter()
            .filter(|k| case.get(k).is_some())
            .count();
        assert_eq!(provenance, 1, "{name}: one of verified, derived, reference");
        problems.extend(check(stage, name, &case));
    }
    assert!(
        problems.is_empty(),
        "{} mismatches:\n{}",
        problems.len(),
        problems.join("\n")
    );
    names.len()
}

#[test]
fn none_keeps_the_dialect_values() {
    assert!(run_cases(Expansion::None) >= 30);
}

#[test]
fn dotenv_expand_10_matches_10_0_0() {
    assert!(run_cases(Expansion::DotenvExpand10) >= 30);
}

#[test]
fn dotenv_expand_13_matches_13_0_0_and_12_0_2() {
    assert!(run_cases(Expansion::DotenvExpand13) >= 30);
}

#[test]
fn compose_matches_compose_go() {
    assert!(run_cases(Expansion::Compose) >= 30);
}

#[test]
fn direnv_matches_direnv() {
    assert!(run_cases(Expansion::Direnv) >= 30);
}

#[test]
fn devcontainer_matches_the_cli() {
    assert!(run_cases(Expansion::Devcontainer) >= 30);
}

#[test]
fn stage_names_round_trip() {
    for stage in Expansion::ALL {
        assert_eq!(Expansion::from_name(stage.name()), Some(stage));
    }
    assert_eq!(
        Expansion::from_name("dotenv-expand-12"),
        Some(Expansion::DotenvExpand13)
    );
    assert_eq!(Expansion::from_name("systemd"), None);
}

const SECRET: &str = "s3cr3t-value-text";

#[test]
fn no_value_reaches_debug_or_errors() {
    let input = format!("A={SECRET}\nB=$A\nC=${{Q:?{SECRET}}}\nD=$(x{SECRET})\n");
    let lookup = |_: &str| Some(Zeroizing::new(SECRET.to_owned()));
    for stage in Expansion::ALL {
        let dialect = match stage {
            Expansion::Compose => Dialect::Compose,
            Expansion::Direnv => Dialect::DirenvDotenv,
            _ => Dialect::Dotenv16,
        };
        if stage == Expansion::Devcontainer {
            continue;
        }
        let doc = dialect.parse(input.as_bytes()).expect("parse");
        let shown = match stage.expand_documents(&[&doc], &lookup, &HostContext::default()) {
            Ok(x) => format!("{x:?} {:?}", x.findings()),
            Err(e) => format!("{e} {e:?}"),
        };
        assert!(!shown.contains(SECRET), "{stage:?}: {shown}");
    }
    let json = format!("{{\"containerEnv\": {{\"A\": \"{SECRET}${{localEnv:H}}\"}}}}");
    let doc = Dialect::DevcontainerJson
        .parse(json.as_bytes())
        .expect("parse");
    let x = Expansion::Devcontainer
        .expand_documents(&[&doc], &lookup, &HostContext::default())
        .expect("expand");
    assert!(!format!("{x:?}").contains(SECRET));
}

#[test]
fn literal_text_is_flagged_not_run() {
    let doc = Dialect::Dotenv16
        .parse(b"A=$(id)\nB=a`id`\nC=encrypted:AAAA\n")
        .expect("parse");
    let none = |_: &str| None;
    let x = Expansion::DotenvExpand13
        .expand_documents(&[&doc], &none, &HostContext::default())
        .expect("expand");
    assert_eq!(x.value(0, 0).map(|v| v.as_str()), Some("$(id)"));
    assert_eq!(x.value(0, 1).map(|v| v.as_str()), Some("a`id`"));
    assert_eq!(x.value(0, 2).map(|v| v.as_str()), Some("encrypted:AAAA"));
    let codes: Vec<FindingCode> = x.findings().iter().map(|f| f.code).collect();
    assert!(codes.contains(&FindingCode::CommandSubstitution));
    assert!(codes.contains(&FindingCode::EncryptedValue));
}

/// Large enough to show a quadratic walk, small enough for a debug build.
const SIZE: usize = if cfg!(debug_assertions) {
    1 << 16
} else {
    1 << 18
};
const BOUND: Duration = Duration::from_secs(3);

fn repeat(head: &str, unit: &str, tail: &str) -> String {
    let mut out = String::from(head);
    while out.len() < SIZE {
        out.push_str(unit);
    }
    out.push_str(tail);
    out
}

#[test]
fn pathological_values_expand_in_linear_time() {
    let shapes = [
        ("references", repeat("A=1\nB=", "$A", "\n")),
        ("braced references", repeat("A=1\nB=", "${A}", "\n")),
        ("unset references", repeat("B=", "${Q}", "\n")),
        ("escaped dollars", repeat("A=1\nB=", "\\$A", "\n")),
        ("open braces", repeat("B=", "${", "\n")),
        ("dollars", repeat("B=", "$", "\n")),
        ("self growth", repeat("A=", "$A$A", "\n")),
        ("amp replacement", repeat("A=$&\nB=", "$A", "\n")),
        ("many keys", repeat("", "A=$A$A\n", "")),
        ("defaults", repeat("B=", "${Q:-${Q:-x}}", "\n")),
        ("devcontainer", repeat("B=", "${localEnv:Q}${", "\n")),
    ];
    let lookup = |name: &str| (name == "Q").then(|| Zeroizing::new("$Q$Q".to_owned()));
    let host = HostContext::default();
    let mut report = Vec::new();
    for (name, input) in &shapes {
        for stage in Expansion::ALL {
            let dialect = match stage {
                Expansion::Compose => Dialect::Compose,
                Expansion::Direnv => Dialect::DirenvDotenv,
                Expansion::Devcontainer => Dialect::DevcontainerJson,
                _ => Dialect::Dotenv16,
            };
            let input = if stage == Expansion::Devcontainer {
                let value = input.replace('\\', "/").replace('\n', " ");
                format!("{{\"containerEnv\": {{\"A\": \"{value}\"}}}}")
            } else {
                input.clone()
            };
            // A dialect may refuse a shape; only the stages are timed.
            let Ok(doc) = dialect.parse(input.as_bytes()) else {
                continue;
            };
            let started = Instant::now();
            let _ = stage.expand_documents(&[&doc], &lookup, &host);
            let took = started.elapsed();
            report.push(format!("{stage:?} {name}: {took:?}"));
            assert!(took < BOUND, "{stage:?} {name} took {took:?}");
        }
    }
    println!("{}", report.join("\n"));
}

fn refusal(stage: Expansion, dialect: Dialect, inputs: &[&str]) -> Option<FindingCode> {
    let docs: Vec<Document> = inputs
        .iter()
        .map(|i| dialect.parse(i.as_bytes()).expect("parse"))
        .collect();
    let refs: Vec<&Document> = docs.iter().collect();
    let none = |_: &str| None;
    let started = Instant::now();
    let result = stage.expand_documents(&refs, &none, &HostContext::new());
    let took = started.elapsed();
    assert!(took < BOUND, "{stage:?} took {took:?}");
    result.err().map(|e| e.0.code)
}

/// Each unit reads what earlier units wrote; that output must not raise the budget.
#[test]
fn budget_spans_units() {
    let a = format!("A={}\n", "x".repeat(1000));
    let refs = |from: &str, to: &str| format!("{to}={}\n", format!("${from}").repeat(16));
    let (b, c, d) = (refs("A", "B"), refs("B", "C"), refs("C", "D"));
    let units = [a.as_str(), b.as_str(), c.as_str(), d.as_str()];
    for stage in [Expansion::DotenvExpand13, Expansion::DotenvExpand10] {
        assert_eq!(
            refusal(stage, Dialect::Dotenv16, &units),
            Some(FindingCode::ExpansionLimit),
            "{stage:?}"
        );
    }
}

/// Ten keys, each ten copies of the one before, would reach 10^11 bytes.
#[test]
fn key_chains_are_bounded() {
    let mut text = String::from("K0=aaaaaaaaaa\n");
    for k in 1..10 {
        let line = format!("K{k}={}\n", format!("${{K{}}}", k - 1).repeat(10));
        text.push_str(&line);
    }
    for (stage, dialect) in [
        (Expansion::Compose, Dialect::Compose),
        (Expansion::Direnv, Dialect::DirenvDotenv),
        (Expansion::DotenvExpand13, Dialect::Dotenv16),
        (Expansion::DotenvExpand10, Dialect::Dotenv16),
    ] {
        assert_eq!(
            refusal(stage, dialect, &[&text]),
            Some(FindingCode::ExpansionLimit),
            "{stage:?}"
        );
    }
}

#[test]
fn single_quotes_and_escapes_are_not_command_substitution() {
    let doc = Dialect::Dotenv16
        .parse(b"A='$(id)'\nB=\\$(id)\nC=$$(id)\nD=x$(id)\n")
        .expect("parse");
    let none = |_: &str| None;
    let x = Expansion::DotenvExpand13
        .expand_documents(&[&doc], &none, &HostContext::new())
        .expect("expand");
    let flagged: Vec<usize> = x
        .findings()
        .iter()
        .filter(|f| f.code == FindingCode::CommandSubstitution)
        .map(|f| f.entry)
        .collect();
    assert_eq!(flagged, [3]);
}
