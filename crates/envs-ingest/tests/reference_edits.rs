//! Edits checked by the reference readers: each scenario's edited bytes are stored under
//! `tests/layouts/<dialect>/edits/`, with how the reference reads them: `generate.mjs` records
//! that for the JavaScript readers, and the reference harness at the pinned tag named in each
//! JSON for the others. Set `ENVS_WRITE_EDITS=1` to rewrite the stored bytes, then rerun the
//! recorder. Fake values.

mod common;

use std::fs;
use std::path::Path;

use common::{Json, corpus_dir, parse};
use envs_ingest::{Dialect, Document};

enum Op {
    Set(&'static str, &'static str),
    Remove(&'static str),
}

static SCENARIOS: [(&str, &str, Op); 16] = [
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

/// Shapes only the strict dialects read in their own way: joined parts and repeated quotes.
static STRICT_SCENARIOS: [(&str, &str, Op); 3] = [
    ("set-joined", "A='a'b\nB=2\n", Op::Set("A", "new")),
    (
        "set-joined-quotes",
        "A=\"a\" 'b'\nB=2\n",
        Op::Set("A", "x y"),
    ),
    (
        "set-repeated-quote",
        "A='a' 'b'\nB=2\n",
        Op::Set("A", "it's"),
    ),
];

/// The envrc-literal dialect takes export lines only, so its scenarios are its own.
static ENVRC_SCENARIOS: [(&str, &str, Op); 17] = [
    (
        "set-bare",
        "# head\nexport A=old\nexport B=2\n",
        Op::Set("A", "new"),
    ),
    (
        "set-single",
        "export A='old' # keep\nexport B=2\n",
        Op::Set("A", "new"),
    ),
    (
        "set-quote",
        "export A=plain\nexport B=2\n",
        Op::Set("A", "it's"),
    ),
    (
        "set-space",
        "export A=plain\nexport B=2\n",
        Op::Set("A", "two words"),
    ),
    (
        "set-newline",
        "export A='x'\nexport B=2\n",
        Op::Set("A", "l1\nl2"),
    ),
    ("set-empty", "export A=full\nexport B=2\n", Op::Set("A", "")),
    (
        "set-shell-text",
        "export A=plain\nexport B=2\n",
        Op::Set("A", "$HOME `id` \\ * ~ ;"),
    ),
    (
        "set-duplicate",
        "export A=1\nexport B=2\nexport A=3\n",
        Op::Set("A", "4"),
    ),
    (
        "set-beside-unreadable",
        "export A=1\nB=$(date)\necho hi\n",
        Op::Set("A", "x y"),
    ),
    (
        "set-concatenated",
        "export A='a'\\''b'\nexport B=2\n",
        Op::Set("A", "c'd"),
    ),
    (
        "set-non-ascii",
        "export A=1\nexport B=2\n",
        Op::Set("A", "\u{fc}\u{2713}"),
    ),
    (
        "set-tabs",
        "\texport\tA=1  # c\nexport B=2\n",
        Op::Set("A", "new"),
    ),
    ("append-lf", "export A=1\n", Op::Set("NEW", "v")),
    ("append-no-eol", "export A=1", Op::Set("NEW", "v w")),
    (
        "append-after-dotenv",
        "dotenv\nexport A=1\n",
        Op::Set("NEW", "it's"),
    ),
    (
        "remove-duplicates",
        "export A=1\n# c\nexport B=2\nexport A=3\n",
        Op::Remove("A"),
    ),
    (
        "remove-multiline",
        "export A='l1\nl2'\nexport B=2\n",
        Op::Remove("A"),
    ),
];

/// devcontainer.json scenarios: string members of the two environment objects.
static DEVCONTAINER_SCENARIOS: [(&str, &str, Op); 19] = [
    (
        "set-basic",
        "{\n  // c\n  \"containerEnv\": {\n    \"A\": \"old\",\n    \"B\": \"2\"\n  }\n}\n",
        Op::Set("A", "new"),
    ),
    (
        "set-escapes",
        "{\"containerEnv\": {\"A\": \"1\", \"B\": \"2\"}}",
        Op::Set("A", "say \"hi\" \\ /\n\t\r\u{8}\u{c}\u{1}\u{1f}"),
    ),
    (
        "set-non-ascii",
        "{\"containerEnv\": {\"A\": \"1\", \"B\": \"2\"}}",
        Op::Set("A", "\u{fc}\u{2713}\u{1d11e}"),
    ),
    (
        "set-remote",
        "{\"containerEnv\": {\"A\": \"c\", \"B\": \"2\"}, \"remoteEnv\": {\"A\": \"r\"}}",
        Op::Set("A", "x"),
    ),
    (
        "set-duplicate",
        "{\"containerEnv\": {\"A\": \"1\", \"B\": \"2\", \"A\": \"3\"}}",
        Op::Set("A", "4"),
    ),
    (
        "set-empty",
        "{\"remoteEnv\": {\"A\": \"full\", \"B\": \"2\"}}",
        Op::Set("A", ""),
    ),
    (
        "set-crlf",
        "{\r\n  \"remoteEnv\": {\r\n    \"A\": \"1\",\r\n    \"B\": \"2\"\r\n  }\r\n}\r\n",
        Op::Set("A", "two words"),
    ),
    (
        "set-escaped-neighbors",
        "{\"containerEnv\": {\"A\": \"\\u0041\", \"B\": \"\\u00e9\\n\"}}",
        Op::Set("A", "z"),
    ),
    (
        "set-beside-variable",
        "{\"containerEnv\": {\"A\": \"${localEnv:HOME}\", \"B\": \"1\"}}",
        Op::Set("B", "2"),
    ),
    (
        "set-trailing-comma",
        "{\n  \"containerEnv\": {\n    \"A\": \"1\",\n    \"B\": \"2\",\n  },\n}\n",
        Op::Set("B", "it's"),
    ),
    (
        "remove-last",
        "{\n  \"containerEnv\": {\n    \"A\": \"1\",\n    \"B\": \"2\"\n  }\n}\n",
        Op::Remove("B"),
    ),
    (
        "remove-first",
        "{\n  \"containerEnv\": {\n    \"A\": \"1\",\n    \"B\": \"2\"\n  }\n}\n",
        Op::Remove("A"),
    ),
    (
        "remove-only",
        "{\"containerEnv\": {\"A\": \"1\"}, \"remoteEnv\": {\"B\": \"2\"}}",
        Op::Remove("A"),
    ),
    (
        "remove-both-scopes",
        "{\"containerEnv\": {\"A\": \"c\", \"B\": \"1\"},\n \"remoteEnv\": {\"A\": \"r\"}}",
        Op::Remove("A"),
    ),
    (
        "remove-commented",
        "{\"containerEnv\": {\n  // about A\n  \"A\": \"1\", // trailing\n  \"B\": \"2\"\n}}",
        Op::Remove("A"),
    ),
    (
        "remove-same-line",
        "{\"containerEnv\": {\"B\": \"2\", \"A\": \"1\", \"C\": \"3\"}}",
        Op::Remove("A"),
    ),
    (
        "remove-comment-before-comma",
        "{\"containerEnv\": {\"A\": \"1\" /* c */, \"B\": \"2\"}}",
        Op::Remove("A"),
    ),
    (
        "remove-comma-next-line",
        "{\"containerEnv\": {\n  \"A\": \"1\"\n  , \"B\": \"2\"\n}}",
        Op::Remove("A"),
    ),
    (
        "set-both-control",
        "{\"containerEnv\": {\"A\": \"1\"},\n \"remoteEnv\": {\"A\": \"2\"}}",
        Op::Set("A", "a\nb"),
    ),
];

const STRICT: [Dialect; 6] = [
    Dialect::Compose,
    Dialect::ComposeRaw,
    Dialect::DirenvDotenv,
    Dialect::Systemd,
    Dialect::EnvrcLiteral,
    Dialect::DevcontainerJson,
];

/// The scenarios a dialect is checked on, and the extension of its stored files.
fn scenarios(dialect: Dialect) -> (Vec<&'static (&'static str, &'static str, Op)>, &'static str) {
    match dialect {
        Dialect::EnvrcLiteral => (ENVRC_SCENARIOS.iter().collect(), "envrc"),
        Dialect::DevcontainerJson => (DEVCONTAINER_SCENARIOS.iter().collect(), "jsonc"),
        _ if STRICT.contains(&dialect) => {
            (SCENARIOS.iter().chain(&STRICT_SCENARIOS).collect(), "env")
        }
        _ => (SCENARIOS.iter().collect(), "env"),
    }
}

/// The edited bytes, or None when a strict dialect refuses the input or the edit is refused.
fn edited(dialect: Dialect, input: &str, op: &Op) -> Option<Vec<u8>> {
    let Ok(mut doc) = dialect.parse(input.as_bytes()) else {
        assert!(STRICT.contains(&dialect), "{dialect:?} refused {input:?}");
        return None;
    };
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
    // The harness reports values only; findings are recorded for the JavaScript readers.
    if expected.get("findings").is_some() {
        let mut ours: Vec<(i64, String)> = reread
            .findings()
            .iter()
            .map(|f| (i64::from(f.line), f.code.name().to_owned()))
            .collect();
        ours.sort();
        assert_eq!(ours, reference_findings(&expected), "{dialect:?} {name}");
    }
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
    if STRICT.contains(&dialect) {
        let derived = expected.get("derived").map(Json::str);
        assert_eq!(derived, Some("reference-harness"), "{dialect:?} {name}");
    }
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
    let mut strict = 0;
    for dialect in Dialect::ALL {
        let dir = corpus_dir().join(dialect.name()).join("edits");
        if write {
            fs::create_dir_all(&dir).expect("edits directory");
        }
        let (list, extension) = scenarios(dialect);
        for (name, input, op) in list {
            let path = dir.join(format!("{name}.{extension}"));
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
            strict += usize::from(STRICT.contains(&dialect));
        }
    }
    assert!(write || checked >= 80, "only {checked} reference edits");
    assert!(
        write || strict >= 40,
        "only {strict} strict reference edits"
    );
}
