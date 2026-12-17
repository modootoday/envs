//! Edits rewrite only what they must and always read back. All values are fake.

mod common;

use std::fs;

use common::corpus_dir;
use envs_ingest::{Dialect, Document, EditError, FindingCode, QuoteStyle};

/// The dialects of JavaScript readers, which drop the reserved key.
const JS: [Dialect; 3] = [Dialect::Dotenv16, Dialect::NodeParseEnv, Dialect::Envs0];

/// The dialects that read KEY=value lines, which the shared tests below write.
const LINE_DIALECTS: [Dialect; 7] = [
    Dialect::Dotenv16,
    Dialect::NodeParseEnv,
    Dialect::Envs0,
    Dialect::Compose,
    Dialect::ComposeRaw,
    Dialect::DirenvDotenv,
    Dialect::Systemd,
];

/// The dialects whose reference ends a line at a lone CR.
const LONE_CR: [Dialect; 4] = [
    Dialect::Dotenv16,
    Dialect::Envs0,
    Dialect::DirenvDotenv,
    Dialect::Systemd,
];

fn doc(dialect: Dialect, text: &str) -> Document {
    dialect.parse(text.as_bytes()).expect("parse")
}

fn printed(d: &Document) -> String {
    String::from_utf8(d.dialect().print(d).to_vec()).expect("utf-8")
}

#[test]
fn set_keeps_quote_style_comments_and_export() {
    // Compose raw has no export prefix, and systemd drops the line as an invalid name.
    let dialects = [
        Dialect::Dotenv16,
        Dialect::NodeParseEnv,
        Dialect::Envs0,
        Dialect::Compose,
        Dialect::DirenvDotenv,
    ];
    for dialect in dialects {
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
    for dialect in LINE_DIALECTS {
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
    for dialect in LONE_CR {
        let mut d = doc(dialect, "A=1\rB=2\r");
        d.set("NEW", "v").expect("append");
        assert_eq!(printed(&d), "A=1\rB=2\rNEW=v\r", "{dialect:?}");
        let mut d = doc(dialect, "A=1\rB=2");
        d.set("NEW", "v").expect("append");
        assert_eq!(printed(&d), "A=1\rB=2\rNEW=v\r", "{dialect:?}");
    }
    for dialect in LINE_DIALECTS {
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
    for dialect in JS {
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
    for dialect in LINE_DIALECTS {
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

#[test]
fn non_javascript_dialects_store_the_reserved_key_as_any_other() {
    for dialect in [
        Dialect::Compose,
        Dialect::ComposeRaw,
        Dialect::DirenvDotenv,
        Dialect::Systemd,
    ] {
        let mut d = doc(dialect, "__proto__=1\nA=2\n");
        assert_eq!(d.get("__proto__").map(|e| e.value().as_str()), Some("1"));
        assert!(codes(&d).is_empty(), "{dialect:?}");
        d.set("__proto__", "3").expect("set");
        assert_eq!(printed(&d), "__proto__=3\nA=2\n", "{dialect:?}");
        assert_eq!(d.remove("__proto__"), Ok(true), "{dialect:?}");
        assert_eq!(printed(&d), "A=2\n", "{dialect:?}");
    }
}

#[test]
fn systemd_rewrites_a_joined_value_whole_with_a_finding() {
    let mut d = doc(Dialect::Systemd, "A=\"a\" 'b'c  \nB=2\n");
    assert_eq!(d.get("A").map(|e| e.value().as_str()), Some("abc"));
    assert_eq!(
        d.get("A").map(envs_ingest::Entry::quote),
        Some(QuoteStyle::Double)
    );
    d.set("A", "new").expect("set");
    assert_eq!(printed(&d), "A=new  \nB=2\n");
    assert_eq!(codes(&d), [(1, FindingCode::QuoteStyleChanged)]);
    let mut d = doc(Dialect::Systemd, "A='a'\"b\"\n");
    d.set("A", "l1\nl2").expect("set");
    assert_eq!(printed(&d), "A='l1\nl2'\n");
    assert_eq!(codes(&d), [(1, FindingCode::QuoteStyleChanged)]);
}

fn codes(d: &Document) -> Vec<(u32, FindingCode)> {
    d.findings().iter().map(|f| (f.line, f.code)).collect()
}

#[test]
fn compose_keeps_a_dollar_literal_in_single_quotes() {
    let mut d = doc(Dialect::Compose, "A=plain\n");
    d.set("A", "a$b").expect("set");
    assert_eq!(printed(&d), "A=\x27a$b\x27\n");
    assert_eq!(codes(&d), [(1, FindingCode::QuoteStyleChanged)]);

    let mut d = doc(Dialect::Compose, "A=\"x\" # c\n");
    d.set("A", "l1\nl2").expect("set");
    assert_eq!(printed(&d), "A=\"l1\\nl2\" # c\n");
    assert_eq!(d.set("A", "$x"), Ok(()));
    assert_eq!(
        d.get("A").map(envs_ingest::Entry::quote),
        Some(QuoteStyle::Single)
    );
}

#[test]
fn compose_raw_writes_values_verbatim() {
    let mut d = doc(Dialect::ComposeRaw, "A=1\n");
    d.set("A", " two words # \"q\" ").expect("set");
    assert_eq!(printed(&d), "A= two words # \"q\" \n");
    assert_eq!(d.set("A", "a\nb"), Err(EditError::Unrepresentable));
    assert_eq!(d.set("A B", "x"), Err(EditError::InvalidKey));
}

#[test]
fn direnv_quotes_what_the_line_pattern_cannot_hold_bare() {
    let mut d = doc(Dialect::DirenvDotenv, "export A=plain # c\n");
    d.set("A", "a b").expect("set");
    assert_eq!(printed(&d), "export A=\x27a b\x27 # c\n");
    assert_eq!(codes(&d), [(1, FindingCode::QuoteStyleChanged)]);
}

#[test]
fn systemd_escapes_backslashes_and_keeps_dropped_lines() {
    let mut d = doc(Dialect::Systemd, "export B=1\nA=plain\n");
    assert_eq!(codes(&d), [(1, FindingCode::InvalidKey)]);
    d.set("A", "back\\slash").expect("set");
    assert_eq!(printed(&d), "export B=1\nA=back\\\\slash\n");
    d.set("A", "l1\nl2").expect("set");
    assert_eq!(printed(&d), "export B=1\nA=\x27l1\nl2\x27\n");
    assert_eq!(d.remove("A"), Ok(true));
    assert_eq!(printed(&d), "export B=1\n");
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
        let extension = match dialect {
            Dialect::EnvrcLiteral => "envrc",
            Dialect::DevcontainerJson => "jsonc",
            _ => "env",
        };
        for item in fs::read_dir(&dir).expect("corpus") {
            let path = item.expect("entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some(extension) {
                continue;
            }
            let bytes = fs::read(&path).expect("input");
            // A refused case has nothing to edit.
            let Ok(base) = dialect.parse(&bytes) else {
                continue;
            };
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

#[test]
fn envrc_writes_single_quotes_with_the_escaped_quote_form() {
    let mut d = doc(
        Dialect::EnvrcLiteral,
        "# c\nexport A=plain # keep\nexport B='x'\n",
    );
    d.set("A", "next").expect("set");
    assert_eq!(printed(&d), "# c\nexport A=next # keep\nexport B='x'\n");
    assert_eq!(codes(&d), []);
    d.set("A", "it's $HOME").expect("set");
    assert_eq!(
        printed(&d),
        "# c\nexport A='it'\\''s $HOME' # keep\nexport B='x'\n"
    );
    assert_eq!(codes(&d), [(2, FindingCode::QuoteStyleChanged)]);
    d.set("B", "''").expect("set");
    assert_eq!(
        printed(&d),
        "# c\nexport A='it'\\''s $HOME' # keep\nexport B=\\'\\'\n"
    );
    assert_eq!(d.get("B").map(|e| e.value().as_str()), Some("''"));
    assert_eq!(d.set("A", "a\0b"), Err(EditError::Unrepresentable));
}

#[test]
fn envrc_appends_export_lines_and_refuses_special_names() {
    let mut d = doc(Dialect::EnvrcLiteral, "dotenv .env.local\nexport A=1");
    d.set("NEW", "two words").expect("append");
    assert_eq!(
        printed(&d),
        "dotenv .env.local\nexport A=1\nexport NEW='two words'\n"
    );
    assert_eq!(d.includes().len(), 1);
    for key in ["PWD", "SHLVL", "DIRENV_DIR", "BASH_FUNC_x", "1A", "A-B"] {
        assert_eq!(d.set(key, "x"), Err(EditError::InvalidKey), "{key}");
    }
}

#[test]
fn envrc_never_rewrites_a_line_it_did_not_take() {
    let text = "A=1\nexport B=$(date)\nexport C=3\n";
    let mut d = doc(Dialect::EnvrcLiteral, text);
    assert_eq!(
        codes(&d),
        [(1, FindingCode::NotReadable), (2, FindingCode::NotReadable)]
    );
    assert_eq!(d.remove("B"), Ok(false));
    assert_eq!(printed(&d), text);
    d.set("C", "4").expect("set");
    assert_eq!(printed(&d), "A=1\nexport B=$(date)\nexport C=4\n");
}

#[test]
fn devcontainer_rewrites_only_the_string_literal() {
    let text = "{\n  // c\n  \"containerEnv\": { \"A\": \"1\", \"B\": \"${localEnv:X}\" },\n}\n";
    let mut d = doc(Dialect::DevcontainerJson, text);
    d.set("A", "q\"b\\s\n\t\u{1}\u{fc}").expect("set");
    assert_eq!(
        printed(&d),
        "{\n  // c\n  \"containerEnv\": { \"A\": \"q\\\"b\\\\s\\n\\t\\u0001\u{fc}\", \"B\": \"${localEnv:X}\" },\n}\n"
    );
    // Written as escapes, but the Compose and feature paths of the CLI alter them.
    assert_eq!(codes(&d), [(3, FindingCode::AlteredByTool)]);
    d.set("A", "plain").expect("set");
    assert_eq!(codes(&d), []);
    assert_eq!(
        d.get("B").map(|e| e.value().as_str()),
        Some("${localEnv:X}")
    );
    // The CLI substitutes variables in every string, so a written one would not stay literal.
    assert_eq!(d.set("A", "${localEnv:Y}"), Err(EditError::Unrepresentable));
    assert_eq!(d.set("NEW", "v"), Err(EditError::Unsupported));
}

#[test]
fn devcontainer_removes_members_in_both_objects() {
    let text = "{\"remoteEnv\": {\"A\": \"r\"},\n \"containerEnv\": {\"B\": \"1\", \"A\": \"c\"}}";
    let mut d = doc(Dialect::DevcontainerJson, text);
    assert_eq!(
        d.entries()
            .iter()
            .map(envs_ingest::Entry::scope)
            .collect::<Vec<_>>(),
        [
            Some("containerEnv"),
            Some("containerEnv"),
            Some("remoteEnv")
        ]
    );
    assert_eq!(d.get("A").map(|e| e.value().as_str()), Some("r"));
    assert_eq!(d.remove("A"), Ok(true));
    // JSONC allows the trailing comma the removal leaves.
    assert_eq!(
        printed(&d),
        "{\"remoteEnv\": {},\n \"containerEnv\": {\"B\": \"1\", }}"
    );
}

#[test]
fn devcontainer_sets_the_key_in_both_objects() {
    let text = "{\"containerEnv\": {\"A\": \"c\", \"B\": \"2\"},\n \"remoteEnv\": {\"A\": \"r\"}}";
    let mut d = doc(Dialect::DevcontainerJson, text);
    d.set("A", "x").expect("set");
    // The container keeps containerEnv, so a value left there would stay old.
    assert_eq!(
        printed(&d),
        "{\"containerEnv\": {\"A\": \"x\", \"B\": \"2\"},\n \"remoteEnv\": {\"A\": \"x\"}}"
    );
    let values: Vec<_> = d
        .entries()
        .iter()
        .map(|e| (e.key().to_owned(), e.value().as_str().to_owned(), e.scope()))
        .collect();
    assert_eq!(
        values,
        [
            ("A".to_owned(), "x".to_owned(), Some("containerEnv")),
            ("B".to_owned(), "2".to_owned(), Some("containerEnv")),
            ("A".to_owned(), "x".to_owned(), Some("remoteEnv")),
        ]
    );
    // An earlier duplicate inside one object is overridden there, so it stays as written.
    let mut d = doc(
        Dialect::DevcontainerJson,
        "{\"containerEnv\": {\"A\": \"1\", \"A\": \"2\"}}",
    );
    d.set("A", "3").expect("set");
    assert_eq!(
        printed(&d),
        "{\"containerEnv\": {\"A\": \"1\", \"A\": \"3\"}}"
    );
}

#[test]
fn devcontainer_removes_a_member_with_trivia_before_its_comma() {
    for (text, want) in [
        (
            "{\"containerEnv\": {\"A\": \"1\" /* c */, \"B\": \"2\"}}",
            "{\"containerEnv\": {\"B\": \"2\"}}",
        ),
        (
            "{\"containerEnv\": {\"A\": \"1\"\n  , \"B\": \"2\"}}",
            "{\"containerEnv\": {\"B\": \"2\"}}",
        ),
        (
            "{\"containerEnv\": {\"A\": \"1\" // c\n  , \"B\": \"2\"}}",
            "{\"containerEnv\": {\"B\": \"2\"}}",
        ),
    ] {
        let mut d = doc(Dialect::DevcontainerJson, text);
        assert_eq!(d.remove("A"), Ok(true), "{text:?}");
        assert_eq!(printed(&d), want);
    }
}

#[test]
fn devcontainer_keeps_an_earlier_duplicate_object_as_text() {
    let text = "{\"containerEnv\": {\"A\": 1},\n\"containerEnv\": {\"B\": \"2\"}}";
    let mut d = doc(Dialect::DevcontainerJson, text);
    assert_eq!(codes(&d), [(1, FindingCode::SkippedLine)]);
    d.set("B", "3").expect("set");
    assert_eq!(
        printed(&d),
        "{\"containerEnv\": {\"A\": 1},\n\"containerEnv\": {\"B\": \"3\"}}"
    );
}
