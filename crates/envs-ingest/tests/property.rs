//! Deterministic pseudo-random inputs over the grammar alphabet: no panic, and
//! print(parse(b)) == b for every accepted input in every dialect.

use envs_ingest::{Dialect, ParseError};

/// Dialects whose reference fails on some inputs, or whose reading of them is unconfirmed.
const STRICT: [Dialect; 4] = [
    Dialect::Compose,
    Dialect::ComposeRaw,
    Dialect::DirenvDotenv,
    Dialect::Systemd,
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
/// 4000 inputs: 3916 for each JavaScript dialect and for systemd, 317 for compose, 1025 for
/// compose-raw and 202 for direnv-dotenv, whose line pattern most random lines fail.
const FLOORS: [usize; 7] = [3800, 3800, 3800, 280, 950, 180, 3800];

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
    let mut accepted = [0usize; 7];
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
