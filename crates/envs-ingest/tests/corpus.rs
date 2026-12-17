//! The conformance corpus: every case reads as its reference reader read it, and prints back
//! byte for byte. Expected files come from tools/layouts/generate.mjs; all values are fake.

mod common;

use std::fs;

use common::{Json, corpus_dir, parse};
use envs_ingest::{Dialect, Document, FindingCode};

type Pairs = Vec<(String, String)>;

fn actual_values(doc: &Document) -> Pairs {
    let mut out: Pairs = doc
        .resolved()
        .iter()
        .map(|e| (e.key().to_owned(), e.value().to_string()))
        .collect();
    out.sort();
    out
}

fn expected_values(expected: &Json) -> Pairs {
    let mut out: Pairs = expected
        .get("values")
        .expect("values")
        .arr()
        .iter()
        .map(|pair| {
            (
                pair.arr()[0].str().to_owned(),
                pair.arr()[1].str().to_owned(),
            )
        })
        .collect();
    out.sort();
    out
}

fn actual_findings(doc: &Document) -> Vec<(i64, String)> {
    let mut out: Vec<(i64, String)> = doc
        .findings()
        .iter()
        .map(|f| (i64::from(f.line), f.code.name().to_owned()))
        .collect();
    out.sort();
    out
}

fn expected_findings(expected: &Json) -> Vec<(i64, String)> {
    let mut out: Vec<(i64, String)> = expected
        .get("findings")
        .expect("findings")
        .arr()
        .iter()
        .map(|f| (f.arr()[0].num(), f.arr()[1].str().to_owned()))
        .collect();
    out.sort();
    out
}

/// Compares one input; returns a description of each mismatch.
fn check(dialect: Dialect, name: &str, input: &[u8], expected: &Json) -> Vec<String> {
    let mut problems = Vec::new();
    let refusal = expected.get("error").map(|e| {
        let e = e.arr();
        format!("line {} refused: {}", e[0].num(), e[1].str())
    });
    let doc = match (dialect.parse(input), refusal) {
        (Ok(doc), None) => doc,
        (Err(e), Some(want)) if e.to_string() == want => return problems,
        (Err(e), want) => return vec![format!("{name}: refused: {e}, expected {want:?}")],
        (Ok(_), Some(want)) => return vec![format!("{name}: accepted, expected {want}")],
    };
    if dialect.print(&doc).as_slice() != input {
        problems.push(format!("{name}: print(parse(b)) != b"));
    }
    let (got, want) = (actual_values(&doc), expected_values(expected));
    if got != want {
        problems.push(format!("{name}: values {got:?} != {want:?}"));
    }
    let (got, want) = (actual_findings(&doc), expected_findings(expected));
    if got != want {
        problems.push(format!("{name}: findings {got:?} != {want:?}"));
    }
    if let Some(entries) = expected.get("entries") {
        let got: Vec<String> = doc
            .entries()
            .iter()
            .map(|e| {
                format!(
                    "{} {} {} {} {} {:?}",
                    e.key(),
                    e.lines().first,
                    e.lines().last,
                    e.quote().name(),
                    e.exported(),
                    e.scope()
                )
            })
            .collect();
        let want: Vec<String> = entries
            .arr()
            .iter()
            .map(|e| {
                let e = e.arr();
                let scope = match e.get(5) {
                    None | Some(Json::Null) => None,
                    Some(s) => Some(s.str()),
                };
                format!(
                    "{} {} {} {} {} {:?}",
                    e[0].str(),
                    e[1].num(),
                    e[2].num(),
                    e[3].str(),
                    e[4].bool(),
                    scope
                )
            })
            .collect();
        if got != want {
            problems.push(format!("{name}: entries {got:?} != {want:?}"));
        }
    }
    if let Some(includes) = expected.get("includes") {
        let got: Vec<String> = doc
            .includes()
            .iter()
            .map(|i| format!("{} {:?} {}", i.line(), i.path(), i.required()))
            .collect();
        let want: Vec<String> = includes
            .arr()
            .iter()
            .map(|i| {
                let i = i.arr();
                let path = match &i[1] {
                    Json::Null => None,
                    p => Some(p.str()),
                };
                format!("{} {:?} {}", i[0].num(), path, i[2].bool())
            })
            .collect();
        if got != want {
            problems.push(format!("{name}: includes {got:?} != {want:?}"));
        }
    } else if !doc.includes().is_empty() {
        problems.push(format!("{name}: unexpected includes"));
    }
    // The 0.x reader reports ok for a reserved key; only the reading above drops it.
    let refused = doc
        .findings()
        .iter()
        .any(|f| f.code != FindingCode::ReservedKey);
    if let Some(ok) = expected.get("ok")
        && ok.bool() == refused
    {
        problems.push(format!("{name}: ok flag differs"));
    }
    problems
}

/// The file extension of a corpus input.
fn input_extension(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::EnvrcLiteral => "envrc",
        Dialect::DevcontainerJson => "jsonc",
        _ => "env",
    }
}

fn run_cases(dialect: Dialect) -> usize {
    let dir = corpus_dir().join(dialect.name());
    let extension = input_extension(dialect);
    let mut names: Vec<String> = fs::read_dir(&dir)
        .expect("corpus directory")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|e| e == extension)
        })
        .collect();
    names.sort();
    let mut problems = Vec::new();
    for name in &names {
        let input = fs::read(dir.join(name)).expect("input");
        let stem = &name[..name.len() - extension.len() - 1];
        let expected =
            parse(&fs::read_to_string(dir.join(format!("{stem}.json"))).expect("expected file"));
        assert_eq!(expected.get("dialect").map(Json::str), Some(dialect.name()));
        problems.extend(check(dialect, stem, &input, &expected));
    }
    assert!(
        problems.is_empty(),
        "{} mismatches:\n{}",
        problems.len(),
        problems.join("\n")
    );
    names.len()
}

fn run_random(dialect: Dialect) -> usize {
    let path = corpus_dir().join(dialect.name()).join("random.json");
    let doc = parse(&fs::read_to_string(path).expect("random corpus"));
    let cases = doc.get("cases").expect("cases").arr();
    let mut problems = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let input = case.get("input").expect("input").str();
        let found = check(
            dialect,
            &format!("random[{i}] {input:?}"),
            input.as_bytes(),
            case,
        );
        problems.extend(found);
    }
    assert!(
        problems.is_empty(),
        "{} mismatches:\n{}",
        problems.len(),
        problems.join("\n")
    );
    cases.len()
}

#[test]
fn dotenv16_matches_dotenv_16_3_1() {
    assert!(run_cases(Dialect::Dotenv16) >= 40);
}

#[test]
fn node_parseenv_matches_util_parse_env() {
    assert!(run_cases(Dialect::NodeParseEnv) >= 40);
}

#[test]
fn envs0_matches_the_0x_reader() {
    assert!(run_cases(Dialect::Envs0) >= 40);
}

#[test]
fn compose_matches_compose_go() {
    assert!(run_cases(Dialect::Compose) >= 40);
}

#[test]
fn compose_raw_matches_kvfile() {
    assert!(run_cases(Dialect::ComposeRaw) >= 40);
}

/// bufio.Scanner holds at most 64 KiB, line break included; a longer line fails the read.
#[test]
fn compose_raw_refuses_a_line_the_scanner_cannot_hold() {
    let line = |len: usize| format!("B=1\nA={}\n", "x".repeat(len - 2));
    let fits = Dialect::ComposeRaw
        .parse(line(65_535).as_bytes())
        .expect("fits");
    assert_eq!(fits.get("A").map(|e| e.value().len()), Some(65_533));
    let refused = Dialect::ComposeRaw.parse(line(65_536).as_bytes());
    assert_eq!(
        refused.map(|_| ()),
        Err(envs_ingest::ParseError::Refused {
            line: 2,
            code: FindingCode::LineTooLong
        })
    );
}

/// systemd keeps an assignment only when `key=value` fits the smallest `ARG_MAX`, NUL included.
#[test]
fn systemd_refuses_an_assignment_past_the_smallest_arg_max() {
    let text = |len: usize| format!("B=1\nA={}\n", "x".repeat(len - 2));
    let fits = Dialect::Systemd
        .parse(text(131_071).as_bytes())
        .expect("fits");
    assert_eq!(fits.get("A").map(|e| e.value().len()), Some(131_069));
    let refused = Dialect::Systemd.parse(text(131_072).as_bytes());
    assert_eq!(
        refused.map(|_| ()),
        Err(envs_ingest::ParseError::Refused {
            line: 2,
            code: FindingCode::AssignmentTooLong
        })
    );
}

/// `read_full_stream` fails a file well past 64 MiB; the band just past it is unconfirmed.
#[test]
fn systemd_refuses_a_file_read_full_stream_cannot_load() {
    let limit = 64 * 1024 * 1024 - 1;
    for (len, code) in [
        (limit + 1, FindingCode::Unconfirmed),
        (limit + 64 * 1024 + 1, FindingCode::FileTooLarge),
    ] {
        let text = format!("#{}", "x".repeat(len - 1));
        assert_eq!(
            Dialect::Systemd.parse(text.as_bytes()).map(|_| ()),
            Err(envs_ingest::ParseError::Refused { line: 1, code }),
            "{len}"
        );
    }
}

#[test]
fn direnv_dotenv_matches_direnv() {
    assert!(run_cases(Dialect::DirenvDotenv) >= 40);
}

#[test]
fn systemd_matches_env_file_c() {
    assert!(run_cases(Dialect::Systemd) >= 40);
}

#[test]
fn envrc_literal_matches_direnv() {
    assert!(run_cases(Dialect::EnvrcLiteral) >= 40);
}

#[test]
fn devcontainer_json_matches_jsonc_parser() {
    assert!(run_cases(Dialect::DevcontainerJson) >= 40);
}

#[test]
fn dotenv16_matches_on_random_inputs() {
    assert!(run_random(Dialect::Dotenv16) >= 300);
}

#[test]
fn node_parseenv_matches_on_random_inputs() {
    assert!(run_random(Dialect::NodeParseEnv) >= 300);
}

#[test]
fn envs0_matches_on_random_inputs() {
    assert!(run_random(Dialect::Envs0) >= 300);
}
