//! Deterministic pseudo-random inputs over the grammar alphabet: no panic, and
//! print(parse(b)) == b for every accepted input in every dialect.

use envs_ingest::{Dialect, ParseError};

/// Dialects whose reference fails on some inputs, or whose reading of them is unconfirmed.
const STRICT: [Dialect; 6] = [
    Dialect::Compose,
    Dialect::ComposeRaw,
    Dialect::DirenvDotenv,
    Dialect::Systemd,
    Dialect::EnvrcLiteral,
    Dialect::DevcontainerJson,
];

/// xorshift64*: enough spread for input generation, no extra crate.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).expect("fits")
    }
}

/// Inputs each dialect accepted, in the order of `Dialect::ALL`, less a margin. Measured at
/// 4000: 3916 for the JavaScript dialects, systemd and envrc-literal, 317 compose, 1025
/// compose-raw, 202 direnv-dotenv, and none for devcontainer-json, tested on JSON below.
const FLOORS: [usize; 9] = [3800, 3800, 3800, 280, 950, 180, 3800, 3800, 0];

const ATOMS: [&[u8]; 40] = [
    b"A",
    b"B",
    b"k",
    b"_",
    b".",
    b"-",
    b"1",
    b"=",
    b"=",
    b"=",
    b":",
    b" ",
    b" ",
    b"\t",
    b"#",
    b"\"",
    b"'",
    b"`",
    b"\\",
    b"\\n",
    b"\\r",
    b"n",
    b"\n",
    b"\n",
    b"\r\n",
    b"\r",
    b"export ",
    b"export\t",
    b"\xC3\xA9",
    b"\xEF\xBB\xBF",
    b"\x0B",
    b"\xE2\x80\xA8",
    b"\xE2\x80\xA9",
    b"\xC2\xA0",
    b"$",
    b"{",
    b"}",
    b"x y",
    b"=\"",
    b"='",
];

fn input(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    let len = rng.below(40);
    for _ in 0..len {
        out.extend_from_slice(ATOMS[rng.below(ATOMS.len())]);
    }
    if rng.below(50) == 0 {
        out.push(0xFF);
    }
    out
}

#[test]
fn print_parse_is_identity_on_random_inputs() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut accepted = [0usize; 9];
    for _ in 0..4000 {
        let bytes = input(&mut rng);
        for (slot, dialect) in Dialect::ALL.into_iter().enumerate() {
            let doc = match dialect.parse(&bytes) {
                Ok(doc) => doc,
                Err(ParseError::NotUtf8 { .. }) => {
                    assert!(std::str::from_utf8(&bytes).is_err(), "valid UTF-8 refused");
                    continue;
                }
                Err(ParseError::Refused { .. }) => {
                    assert!(STRICT.contains(&dialect), "{dialect:?} refused {bytes:?}");
                    continue;
                }
            };
            accepted[slot] += 1;
            assert_eq!(*dialect.print(&doc), bytes, "{dialect:?} {bytes:?}");
            assert!(doc.nodes().iter().all(|n| n.lines.first <= n.lines.last));
            if let Some(key) = doc.resolved().first().map(|e| e.key().to_owned()) {
                let mut edited = dialect.parse(&bytes).expect("parse");
                if edited.set(&key, "v w").is_ok() {
                    let reread = dialect.parse(&dialect.print(&edited)).expect("reparse");
                    assert_eq!(
                        reread.get(&key).map(|e| e.value().as_str()),
                        Some("v w"),
                        "{dialect:?} {bytes:?}"
                    );
                }
            }
        }
    }
    // Floors sit below the counts measured at this seed; a drop means a dialect began to refuse
    // inputs it used to read.
    let floors = FLOORS;
    for ((dialect, n), floor) in Dialect::ALL.into_iter().zip(accepted).zip(floors) {
        println!("{dialect:?} accepted {n}");
        assert!(n >= floor, "{dialect:?} accepted {n}, below {floor}");
    }
}

/// devcontainer.json inputs: an object holding environment objects and other members, with
/// trivia between tokens, a trailing comma now and then, and in a quarter one byte changed.
fn json_input(rng: &mut Rng) -> Vec<u8> {
    const TRIVIA: [&str; 7] = ["", " ", "\n", "\r\n", "\t", "// c\n", "/* c */"];
    const NAMES: [&str; 4] = [
        "\"containerEnv\"",
        "\"remoteEnv\"",
        "\"image\"",
        "\"customizations\"",
    ];
    const KEYS: [&str; 6] = [
        "\"A\"",
        "\"B\"",
        "\"__proto__\"",
        "\"x y\"",
        "\"\\u00e9\"",
        "\"\"",
    ];
    const VALUES: [&str; 8] = [
        "\"1\"",
        "\"\"",
        "\"a b\"",
        "\"\\n\\\"\"",
        "\"${localEnv:X}\"",
        "\"\\uD83D\\uDE00\"",
        "null",
        "2",
    ];
    let mut out = String::from("{");
    for i in 0..rng.below(4) {
        if i > 0 {
            out.push(',');
        }
        out.push_str(TRIVIA[rng.below(TRIVIA.len())]);
        out.push_str(NAMES[rng.below(NAMES.len())]);
        out.push(':');
        out.push_str(TRIVIA[rng.below(TRIVIA.len())]);
        out.push('{');
        let members = rng.below(4);
        for j in 0..members {
            if j > 0 {
                out.push(',');
            }
            out.push_str(TRIVIA[rng.below(TRIVIA.len())]);
            out.push_str(KEYS[rng.below(KEYS.len())]);
            out.push(':');
            out.push_str(VALUES[rng.below(VALUES.len())]);
            out.push_str(TRIVIA[rng.below(TRIVIA.len())]);
        }
        if members > 0 && rng.below(3) == 0 {
            out.push(',');
        }
        out.push_str(TRIVIA[rng.below(TRIVIA.len())]);
        out.push('}');
    }
    out.push_str(TRIVIA[rng.below(TRIVIA.len())]);
    out.push('}');
    let mut bytes = out.into_bytes();
    if rng.below(4) == 0 {
        let at = rng.below(bytes.len());
        bytes[at] = b"{}[],:\"/\\ x"[rng.below(11)];
    }
    bytes
}

/// Accepted JSON inputs at this seed, less a margin: 2532 were measured.
const JSON_FLOOR: usize = 2400;

#[test]
fn devcontainer_round_trips_and_edits_random_json() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut accepted = 0;
    let dialect = Dialect::DevcontainerJson;
    for _ in 0..4000 {
        let bytes = json_input(&mut rng);
        let Ok(doc) = dialect.parse(&bytes) else {
            continue;
        };
        accepted += 1;
        assert_eq!(*dialect.print(&doc), bytes, "{bytes:?}");
        let keys: Vec<String> = doc.resolved().iter().map(|e| e.key().to_owned()).collect();
        for key in &keys {
            let mut edited = dialect.parse(&bytes).expect("parse");
            edited.set(key, "v w").expect("set");
            let reread = dialect.parse(&dialect.print(&edited)).expect("reparse");
            assert_eq!(reread.get(key).map(|e| e.value().as_str()), Some("v w"));
            let mut edited = dialect.parse(&bytes).expect("parse");
            assert_eq!(edited.remove(key), Ok(true), "{bytes:?}");
            let reread = dialect.parse(&dialect.print(&edited)).expect("reparse");
            assert!(reread.get(key).is_none(), "{bytes:?}");
            assert_eq!(reread.resolved().len() + 1, keys.len(), "{bytes:?}");
        }
    }
    println!("devcontainer-json accepted {accepted}");
    assert!(
        accepted >= JSON_FLOOR,
        "accepted {accepted}, below {JSON_FLOOR}"
    );
}
