//! Edits rewrite only what they must and always read back. All values are fake.

mod common;

use std::fs;

use common::corpus_dir;
use envs_ingest::{Dialect, Document, EditError, FindingCode, QuoteStyle};

fn doc(dialect: Dialect, text: &str) -> Document {
    dialect.parse(text.as_bytes()).expect("parse")
}

fn printed(d: &Document) -> String {
    String::from_utf8(d.dialect().print(d).to_vec()).expect("utf-8")
}

#[test]
fn set_keeps_quote_style_comments_and_export() {
    for dialect in Dialect::ALL {
        let mut d = doc(dialect, "# head\nexport A='old' # keep\nB=\"x\"\n");
        d.set("A", "new").expect("set");
        assert_eq!(
            printed(&d),
            "# head\nexport A='new' # keep\nB=\"x\"\n",
            "{dialect:?}"
        );
        assert_eq!(
            d.get("A").map(envs_ingest::Entry::quote),
            Some(QuoteStyle::Single)
        );
        assert_eq!(d.findings(), []);
    }
}

#[test]
fn set_falls_back_to_the_plainest_style_with_a_finding() {
    let mut d = doc(Dialect::Dotenv16, "A=plain\n");
    d.set("A", "a#b").expect("set");
    assert_eq!(printed(&d), "A='a#b'\n");
    assert_eq!(
        d.findings()
            .iter()
            .map(|f| (f.line, f.code))
            .collect::<Vec<_>>(),
        [(1, FindingCode::QuoteStyleChanged)]
    );

    let mut d = doc(Dialect::Envs0, "A=plain\n");
    d.set("A", "a b").expect("set");
    assert_eq!(printed(&d), "A='a b'\n");

    let mut d = doc(Dialect::Dotenv16, "A='x'\n");
    d.set("A", "l1\nl2").expect("set");
    let reread = Dialect::Dotenv16
        .parse(&Dialect::Dotenv16.print(&d))
        .expect("parse");
    assert_eq!(reread.get("A").map(|e| e.value().as_str()), Some("l1\nl2"));
}

#[test]
fn set_appends_with_the_file_line_ending() {
    for dialect in Dialect::ALL {
        let mut d = doc(dialect, "A=1\r\n");
        d.set("B", "2").expect("append");
        assert_eq!(printed(&d), "A=1\r\nB=2\r\n", "{dialect:?}");
        let mut d = doc(dialect, "A=1");
        d.set("B", "two words").expect("append");
        let text = printed(&d);
        assert!(text.starts_with("A=1\nB="), "{dialect:?}");
        let mut d = doc(dialect, "");
        d.set("B", "").expect("append");
        assert_eq!(printed(&d), "B=\n", "{dialect:?}");
    }
}

#[test]
fn set_appends_with_the_dominant_line_ending_including_lone_cr() {
    for dialect in [Dialect::Dotenv16, Dialect::Envs0] {
        let mut d = doc(dialect, "A=1\rB=2\r");
        d.set("NEW", "v").expect("append");
        assert_eq!(printed(&d), "A=1\rB=2\rNEW=v\r", "{dialect:?}");
        let mut d = doc(dialect, "A=1\rB=2");
        d.set("NEW", "v").expect("append");
        assert_eq!(printed(&d), "A=1\rB=2\rNEW=v\r", "{dialect:?}");
    }
    for dialect in Dialect::ALL {
        let mut d = doc(dialect, "A=1\nB=2\r\nC=3\r\n");
        d.set("NEW", "v").expect("append");
        assert_eq!(printed(&d), "A=1\nB=2\r\nC=3\r\nNEW=v\r\n", "{dialect:?}");
    }
    // Node never reads a lone CR as a line end, so it appends LF.
    let mut d = doc(Dialect::NodeParseEnv, "A=1\rB=2\r");
    d.set("NEW", "v").expect("append");
    assert_eq!(printed(&d), "A=1\rB=2\r\nNEW=v\n");
}

#[test]
fn append_after_a_dangling_separator_is_unstable() {
    for text in ["A:", "A:\n", "B=1\nA:\r\n"] {
        let mut d = doc(Dialect::Dotenv16, text);
        assert_eq!(d.set("NEW", "v"), Err(EditError::Unstable), "{text:?}");
        assert_eq!(printed(&d), text);
    }
}

#[test]
fn reserved_key_is_neither_stored_nor_written() {
    for dialect in Dialect::ALL {
        let text = "__proto__=1\nA=2\nexport __proto__=3\n";
        let mut d = doc(dialect, text);
        assert_eq!(printed(&d), text, "{dialect:?}");
        assert!(d.get("__proto__").is_none(), "{dialect:?}");
        assert_eq!(d.entries().len(), 1, "{dialect:?}");
        let found: Vec<(u32, FindingCode)> =
            d.findings().iter().map(|f| (f.line, f.code)).collect();
        assert_eq!(
            found,
            [(1, FindingCode::ReservedKey), (3, FindingCode::ReservedKey)],
            "{dialect:?}"
        );
        assert_eq!(FindingCode::ReservedKey.name(), "reserved-key");
        assert_eq!(
            d.set("__proto__", "x"),
            Err(EditError::InvalidKey),
            "{dialect:?}"
        );
        assert_eq!(d.remove("__proto__"), Ok(false), "{dialect:?}");
        d.set("A", "4").expect("set beside a reserved key");
        assert_eq!(
            printed(&d),
            "__proto__=1\nA=4\nexport __proto__=3\n",
            "{dialect:?}"
        );
    }
}

#[test]
fn edits_move_findings_with_their_lines() {
    let mut d = doc(Dialect::Dotenv16, "A=1\n!!!\nB=2\n");
    d.remove("A").expect("remove");
    assert_eq!(printed(&d), "!!!\nB=2\n");
    let found: Vec<(u32, FindingCode)> = d.findings().iter().map(|f| (f.line, f.code)).collect();
    assert_eq!(found, [(1, FindingCode::SkippedLine)]);

    let mut d = doc(Dialect::Envs0, "A=1\nB=\x27x\x27 junk\n");
    d.set("A", "l1\nl2").expect("set");
    assert_eq!(printed(&d), "A=\x27l1\nl2\x27\nB=\x27x\x27 junk\n");
    let found: Vec<(u32, FindingCode)> = d.findings().iter().map(|f| (f.line, f.code)).collect();
    assert_eq!(
        found,
        [
            (3, FindingCode::TrailingContent),
            (1, FindingCode::QuoteStyleChanged)
        ]
    );
}

#[test]
fn set_rewrites_the_winning_duplicate_only() {
    let mut d = doc(Dialect::Dotenv16, "A=1\nA=2\n");
    d.set("A", "3").expect("set");
    assert_eq!(printed(&d), "A=1\nA=3\n");
}

#[test]
fn remove_drops_every_assignment_of_the_key() {
    for dialect in Dialect::ALL {
        let mut d = doc(dialect, "A=1\n# c\nB=2\r\nA=3\n");
        assert_eq!(d.remove("A"), Ok(true));
        assert_eq!(printed(&d), "# c\nB=2\r\n", "{dialect:?}");
        assert_eq!(d.remove("A"), Ok(false));
    }
}

#[test]
fn invalid_keys_are_refused() {
    let mut d = doc(Dialect::Dotenv16, "A=1\n");
    assert_eq!(d.set("A B", "x"), Err(EditError::InvalidKey));
    assert_eq!(d.set("", "x"), Err(EditError::InvalidKey));
    let mut d = doc(Dialect::NodeParseEnv, "A=1\n");
    assert_eq!(d.set("A=B", "x"), Err(EditError::InvalidKey));
    assert_eq!(printed(&d), "A=1\n");
}

#[test]
fn unrepresentable_values_leave_the_document_alone() {
    let mut d = doc(Dialect::NodeParseEnv, "A=1\n");
    assert_eq!(d.set("A", "a\rb"), Err(EditError::Unrepresentable));
    assert_eq!(printed(&d), "A=1\n");
}

#[test]
fn debug_output_never_shows_values() {
    let d = doc(Dialect::Dotenv16, "TOKEN=fake-secret-value\n");
    let shown = format!("{d:?}");
    assert!(shown.contains("TOKEN"));
    assert!(!shown.contains("fake-secret-value"));
}

const NEW_VALUES: [&str; 8] = [
    "new",
    "",
    "two words",
    "a#b",
    "it's",
    "say \"hi\"",
    "l1\nl2",
    "\u{00fc}\u{2713}",
];

/// Every key of every corpus file: set reads back and leaves other keys alone, remove too.
#[test]
fn corpus_edits_round_trip() {
    let mut done = 0;
    for dialect in Dialect::ALL {
        let dir = corpus_dir().join(dialect.name());
        for item in fs::read_dir(&dir).expect("corpus") {
            let path = item.expect("entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("env") {
                continue;
            }
            let bytes = fs::read(&path).expect("input");
            let base = dialect.parse(&bytes).expect("parse");
            let keys: Vec<String> = base.resolved().iter().map(|e| e.key().to_owned()).collect();
            for key in &keys {
                for value in NEW_VALUES {
                    let mut d = dialect.parse(&bytes).expect("parse");
                    if d.set(key, value).is_err() {
                        continue;
                    }
                    assert_reads(dialect, &d, &base, key, Some(value), &path);
                    done += 1;
                }
                let mut d = dialect.parse(&bytes).expect("parse");
                if d.remove(key).is_ok() {
                    assert_reads(dialect, &d, &base, key, None, &path);
                }
            }
            let mut d = dialect.parse(&bytes).expect("parse");
            if d.set("NEW_KEY", "added value").is_ok() {
                assert_reads(dialect, &d, &base, "NEW_KEY", Some("added value"), &path);
            }
        }
    }
    assert!(done > 500, "only {done} edits succeeded");
}

fn assert_reads(
    dialect: Dialect,
    d: &Document,
    base: &Document,
    key: &str,
    want: Option<&str>,
    path: &std::path::Path,
) {
    let bytes = dialect.print(d);
    let reread = dialect.parse(&bytes).expect("edited file parses");
    assert_eq!(dialect.print(&reread), bytes);
    assert_eq!(
        reread.get(key).map(|e| e.value().to_string()).as_deref(),
        want,
        "{} {key}",
        path.display()
    );
    for other in base.resolved() {
        if other.key() == key {
            continue;
        }
        assert_eq!(
            reread.get(other.key()).map(|e| e.value().as_str()),
            Some(other.value().as_str()),
            "{}: editing {key} changed {}",
            path.display(),
            other.key()
        );
    }
}
