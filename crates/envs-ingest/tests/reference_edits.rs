//! Edits checked by the reference readers: each scenario's edited bytes are stored under
//! `tests/layouts/<dialect>/edits/`, and `generate.mjs` records how the reference reads them.
//! Set `ENVS_WRITE_EDITS=1` to rewrite the stored bytes, then rerun the generator. Fake values.

mod common;

use std::fs;
use std::path::Path;

use common::{Json, corpus_dir, parse};
use envs_ingest::{Dialect, Document};

enum Op {
    Set(&'static str, &'static str),
    Remove(&'static str),
}

const SCENARIOS: [(&str, &str, Op); 16] = [
    ("set-bare", "# head\nA=old\nB=2\n", Op::Set("A", "new")),
    ("set-single", "A='old' # keep\nB=2\n", Op::Set("A", "new")),
    ("set-double", "export A=\"old\"\nB=2\n", Op::Set("A", "new")),
    ("set-hash", "A=plain\nB=2\n", Op::Set("A", "a#b")),
    ("set-space", "A=plain\nB=2\n", Op::Set("A", "two words")),
    ("set-quote", "A=plain\nB=2\n", Op::Set("A", "it's")),
    ("set-newline", "A='x'\nB=2\n", Op::Set("A", "l1\nl2")),
    ("set-empty", "A=full\nB=2\n", Op::Set("A", "")),
    ("set-duplicate", "A=1\nB=2\nA=3\n", Op::Set("A", "4")),
    ("set-crlf", "A=1\r\nB=\"x\"\r\n", Op::Set("B", "y z")),
    ("append-lf", "A=1\n", Op::Set("NEW", "v")),
    ("append-no-eol", "A=1", Op::Set("NEW", "v w")),
    ("append-crlf", "A=1\r\nB=2\r\n", Op::Set("NEW", "v")),
    ("append-cr", "A=1\rB=2\r", Op::Set("NEW", "v")),
    ("remove-duplicates", "A=1\n# c\nB=2\nA=3\n", Op::Remove("A")),
    ("remove-multiline", "A=\"l1\nl2\"\nB=2\n", Op::Remove("A")),
];

fn edited(dialect: Dialect, input: &str, op: &Op) -> Option<Vec<u8>> {
    let mut doc = dialect.parse(input.as_bytes()).expect("parse");
    let ok = match op {
        Op::Set(key, value) => doc.set(key, value).is_ok(),
        Op::Remove(key) => doc.remove(key) == Ok(true),
    };
    ok.then(|| dialect.print(&doc).to_vec())
}

fn values(doc: &Document) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = doc
        .resolved()
        .iter()
        .map(|e| (e.key().to_owned(), e.value().to_string()))
        .collect();
    out.sort();
    out
}

fn reference_values(expected: &Json) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = expected
        .get("values")
        .expect("values")
        .arr()
        .iter()
        .map(|p| (p.arr()[0].str().to_owned(), p.arr()[1].str().to_owned()))
        .collect();
    out.sort();
    out
}

fn reference_findings(expected: &Json) -> Vec<(i64, String)> {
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

/// The reference's reading of the edited file, against what the edit promised.
fn check(dialect: Dialect, name: &str, input: &str, op: &Op, bytes: &[u8], dir: &Path) {
    let expected = parse(
        &fs::read_to_string(dir.join(format!("{name}.json")))
            .unwrap_or_else(|_| panic!("{name}.json: run generate.mjs")),
    );
    let theirs = reference_values(&expected);
    let reread = dialect.parse(bytes).expect("edited file parses");
    assert_eq!(values(&reread), theirs, "{dialect:?} {name}: values");
    let mut ours: Vec<(i64, String)> = reread
        .findings()
        .iter()
        .map(|f| (i64::from(f.line), f.code.name().to_owned()))
        .collect();
    ours.sort();
    assert_eq!(ours, reference_findings(&expected), "{dialect:?} {name}");
    let (key, want) = match op {
        Op::Set(key, value) => (*key, Some(*value)),
        Op::Remove(key) => (*key, None),
    };
    let found = theirs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str());
    assert_eq!(found, want, "{dialect:?} {name}: the reference reads {key}");
    let base = dialect.parse(input.as_bytes()).expect("parse");
    let before: Vec<(String, String)> = values(&base)
        .into_iter()
        .filter(|(k, _)| k != key)
        .collect();
    let after: Vec<(String, String)> = theirs.into_iter().filter(|(k, _)| k != key).collect();
    assert_eq!(before, after, "{dialect:?} {name}: other keys moved");
}

#[test]
fn edits_read_back_in_the_reference_readers() {
    let write = std::env::var_os("ENVS_WRITE_EDITS").is_some();
    let mut checked = 0;
    // Stored edits come from the generator, which covers the JavaScript readers only.
    for dialect in [Dialect::Dotenv16, Dialect::NodeParseEnv, Dialect::Envs0] {
        let dir = corpus_dir().join(dialect.name()).join("edits");
        if write {
            fs::create_dir_all(&dir).expect("edits directory");
        }
        for (name, input, op) in &SCENARIOS {
            let path = dir.join(format!("{name}.env"));
            let Some(bytes) = edited(dialect, input, op) else {
                if write {
                    let _ = fs::remove_file(&path);
                }
                assert!(!path.exists(), "{dialect:?} {name}: stored but now refused");
                continue;
            };
            if write {
                fs::write(&path, &bytes).expect("write edit");
                continue;
            }
            let stored = fs::read(&path).unwrap_or_else(|_| panic!("{dialect:?} {name}: missing"));
            assert_eq!(bytes, stored, "{dialect:?} {name}: edit output changed");
            check(dialect, name, input, op, &bytes, &dir);
            checked += 1;
        }
    }
    assert!(write || checked >= 40, "only {checked} reference edits");
}
