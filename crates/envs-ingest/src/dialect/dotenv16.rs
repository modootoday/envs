//! dotenv 16.3.1: a scanner that walks the LINE regex the way a backtracking engine does.
//!
//! The regex, applied with flags m and g after CR folding:
//! (?:^|^)\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, NodeKind, QuoteStyle};
use crate::dialect::Dialect;
use crate::text::{
    Folded, LineIndex, Terminators, is_js_space, is_js_terminator, js_trim, line_end, line_start,
};
use crate::tile::{Layout, Scan, assemble};

const LAYOUT: Layout = Layout {
    dialect: Dialect::Dotenv16,
    mode: Terminators::Js,
    classify,
};

/// One regex match, in folded char positions.
struct Match {
    /// Where the export prefix or the key starts.
    first: usize,
    key: Range<usize>,
    exported: bool,
    /// Capture group 2, absent when the optional group did not take part.
    raw: Option<Range<usize>>,
    quote: QuoteStyle,
    /// Chars an edit replaces: the quoted literal, or the trimmed bare text.
    edit: Range<usize>,
    end: usize,
}

pub(super) fn parse(text: &str) -> Document {
    let src = text.as_bytes();
    let folded = Folded::new(text);
    let mut scanner = Scanner::new(&folded.chars);
    let index = LineIndex::new(src, Terminators::Js);
    let mut entries = Vec::new();
    let mut pos = 0;
    while let Some(found) = scanner.search(pos) {
        pos = found.end;
        entries.push(entry(&folded, src, &index, &found));
    }
    assemble(
        &LAYOUT,
        src.to_vec(),
        &index,
        Scan {
            entries,
            regions: Vec::new(),
            findings: Vec::new(),
        },
    )
}

fn classify(line: &[u8]) -> NodeKind {
    let text = std::str::from_utf8(line).unwrap_or("?");
    match text.chars().find(|c| !is_js_space(*c)) {
        None => NodeKind::Blank,
        Some('#') => NodeKind::Comment,
        Some(_) => NodeKind::Skipped,
    }
}

fn is_key_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-')
}

const NONE: usize = usize::MAX;
const QUOTES: [(char, QuoteStyle); 3] = [
    ('\'', QuoteStyle::Single),
    ('"', QuoteStyle::Double),
    ('`', QuoteStyle::Backtick),
];

/// For one quote char and every start position of the body star: where the greedy pass
/// stops, and the rightmost escaped quote on that path whose tail matches.
struct QuoteTable {
    stop: Vec<usize>,
    best: Vec<usize>,
}

/// The regex walk with lookup tables, so that every position is examined a bounded number
/// of times and a whole parse stays linear.
struct Scanner<'a> {
    c: &'a [char],
    /// First non-space index at or after i.
    next_solid: Vec<usize>,
    /// Largest terminator index below i, or NONE.
    prev_term: Vec<usize>,
    quotes: [Option<QuoteTable>; 3],
}

impl<'a> Scanner<'a> {
    fn new(c: &'a [char]) -> Self {
        let n = c.len();
        let mut next_solid = vec![n; n + 1];
        for i in (0..n).rev() {
            next_solid[i] = if is_js_space(c[i]) {
                next_solid[i + 1]
            } else {
                i
            };
        }
        let mut prev_term = vec![NONE; n + 1];
        for i in 0..n {
            prev_term[i + 1] = if is_js_terminator(c[i]) {
                i
            } else {
                prev_term[i]
            };
        }
        Self {
            c,
            next_solid,
            prev_term,
            quotes: [None, None, None],
        }
    }

    fn skip_space(&self, i: usize) -> usize {
        self.next_solid[i.min(self.c.len())]
    }

    /// RegExp.prototype.exec from lastIndex `from`: the first anchored position that matches.
    fn search(&mut self, from: usize) -> Option<Match> {
        let n = self.c.len();
        let mut p = from;
        while p <= n {
            if p == 0 || is_js_terminator(self.c[p - 1]) {
                let first = self.skip_space(p);
                if let Some(found) = self.attempt(first) {
                    return Some(found);
                }
                // Every anchor up to first skips to the same first, so it fails too.
                p = first + 1;
            } else {
                p += 1;
            }
        }
        None
    }

    fn attempt(&mut self, first: usize) -> Option<Match> {
        let c = self.c;
        let export: [char; 6] = ['e', 'x', 'p', 'o', 'r', 't'];
        let after = first + 6;
        // The optional prefix is tried first; the key class excludes whitespace, so only the
        // longest prefix can lead to a match.
        if c.get(first..after) == Some(&export[..])
            && c.get(after).is_some_and(|ch| is_js_space(*ch))
        {
            let key = self.skip_space(after);
            if let Some(found) = self.rest(first, key, true) {
                return Some(found);
            }
        }
        self.rest(first, first, false)
    }

    fn rest(&mut self, first: usize, key: usize, exported: bool) -> Option<Match> {
        let c = self.c;
        let mut key_end = key;
        while key_end < c.len() && is_key_char(c[key_end]) {
            key_end += 1;
        }
        if key_end == key {
            return None;
        }
        let after_space = self.skip_space(key_end);
        let value_at = if c.get(after_space) == Some(&'=') {
            after_space + 1
        } else if c.get(key_end) == Some(&':')
            && c.get(key_end + 1).is_some_and(|ch| is_js_space(*ch))
        {
            key_end + 2
        } else {
            return None;
        };
        // The lazy separator tail starts at zero whitespace, and some value branch always
        // succeeds there, so wider separators are never tried.
        let (raw, quote, edit, end) = self.value(value_at)?;
        Some(Match {
            first,
            key: key..key_end,
            exported,
            raw,
            quote,
            edit,
            end,
        })
    }

    fn value(&mut self, v: usize) -> Option<ValueMatch> {
        let c = self.c;
        let open = self.skip_space(v);
        for (slot, (q, style)) in QUOTES.into_iter().enumerate() {
            if c.get(open) != Some(&q) {
                continue;
            }
            if let Some(close) = self.closing(slot, open) {
                let end = self.trailing(close + 1)?;
                return Some((Some(v..close + 1), style, open..close + 1, end));
            }
        }
        if v < c.len() && !matches!(c[v], '#' | '\r' | '\n') {
            let mut e = v;
            while e < c.len() && !matches!(c[e], '#' | '\r' | '\n') {
                e += 1;
            }
            let end = self.trailing(e)?;
            let lead = c[v..e].iter().take_while(|ch| is_js_space(**ch)).count();
            let tail = c[v..e]
                .iter()
                .rev()
                .take_while(|ch| is_js_space(**ch))
                .count();
            let edit = if lead == e - v {
                v..v
            } else {
                v + lead..e - tail
            };
            return Some((Some(v..e), QuoteStyle::Bare, edit, end));
        }
        let end = self.trailing(v)?;
        Some((None, QuoteStyle::Bare, v..v, end))
    }

    /// The closing quote the backtracking star settles on: the stop of the greedy pass when
    /// its tail matches, else the rightmost escaped quote on the path whose tail matches.
    fn closing(&mut self, slot: usize, open: usize) -> Option<usize> {
        if self.quotes[slot].is_none() {
            self.quotes[slot] = Some(self.table(QUOTES[slot].0));
        }
        let table = self.quotes[slot].as_ref()?;
        let stop = table.stop[open + 1];
        let best = table.best[open + 1];
        if stop < self.c.len() && self.tail_matches(stop + 1) {
            return Some(stop);
        }
        (best != NONE).then_some(best)
    }

    fn table(&self, q: char) -> QuoteTable {
        let c = self.c;
        let n = c.len();
        let mut stop = vec![n; n + 2];
        let mut best = vec![NONE; n + 2];
        for i in (0..n).rev() {
            if c[i] == q {
                stop[i] = i;
            } else if c[i] == '\\' && c.get(i + 1) == Some(&q) {
                stop[i] = stop[i + 2];
                best[i] = if best[i + 2] != NONE {
                    best[i + 2]
                } else if self.tail_matches(i + 2) {
                    i + 1
                } else {
                    NONE
                };
            } else {
                stop[i] = stop[i + 1];
                best[i] = best[i + 1];
            }
        }
        QuoteTable { stop, best }
    }

    /// Whether the tail \s*(?:#.*)?$ matches from `s`.
    fn tail_matches(&self, s: usize) -> bool {
        let t = self.skip_space(s);
        t == self.c.len() || self.c[t] == '#' || self.term_between(s, t).is_some()
    }

    /// The largest terminator index in s..t.
    fn term_between(&self, s: usize, t: usize) -> Option<usize> {
        let i = self.prev_term[t];
        (i != NONE && i >= s).then_some(i)
    }

    /// The tail \s*(?:#.*)?$ from `s`; returns where the match ends.
    fn trailing(&self, s: usize) -> Option<usize> {
        let c = self.c;
        let t = self.skip_space(s);
        if t == c.len() {
            return Some(t);
        }
        if c[t] == '#' {
            let mut e = t;
            while e < c.len() && !is_js_terminator(c[e]) {
                e += 1;
            }
            return Some(e);
        }
        self.term_between(s, t)
    }
}

type ValueMatch = (Option<Range<usize>>, QuoteStyle, Range<usize>, usize);

fn entry(folded: &Folded, src: &[u8], index: &LineIndex, m: &Match) -> Entry {
    let c = &folded.chars;
    let raw: &[char] = m.raw.clone().map_or(&[], |r| &c[r]);
    let value = decode(raw);
    let first_byte = folded.offs[m.first];
    let edit_bytes = folded.bytes(&m.edit);
    let start = line_start(src, first_byte, Terminators::Js);
    let end = line_end(src, edit_bytes.end, Terminators::Js);
    let last_byte = edit_bytes
        .end
        .saturating_sub(1)
        .max(edit_bytes.start)
        .max(first_byte);
    Entry {
        key: folded.string(m.key.clone()),
        value,
        quote: m.quote,
        concatenated: false,
        exported: m.exported,
        lines: LineSpan {
            first: index.line_of(first_byte),
            last: index.line_of(last_byte),
        },
        value_span: edit_bytes,
        span: start..end,
        scope: None,
    }
}

/// The post-processing in dotenv parse: trim, strip one pair of quotes, expand in double quotes.
fn decode(raw: &[char]) -> Zeroizing<String> {
    let trimmed = js_trim(raw);
    let double = trimmed.first() == Some(&'"');
    let stripped = strip_quotes(trimmed);
    // Sized in bytes for the widest char, so the buffer never moves and leaves no copy behind.
    let mut out = Zeroizing::new(String::with_capacity(stripped.len() * 4));
    if double {
        let once = expand(&stripped, 'n', '\n');
        out.extend(expand(&once, 'r', '\r').iter());
    } else {
        out.extend(stripped.iter());
    }
    out
}

/// The quote-stripping replace of dotenv parse, with flags m and g: a quote at a line start
/// pairs with the last same quote that ends a line.
fn strip_quotes(s: &[char]) -> Zeroizing<Vec<char>> {
    // The greedy body always reaches the last line-ending quote, so one index per quote char
    // answers every anchored opener.
    let last = |q: char| {
        (0..s.len())
            .rev()
            .find(|&j| s[j] == q && (j + 1 == s.len() || is_js_terminator(s[j + 1])))
    };
    let closes = [last('\''), last('"'), last('`')];
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        let anchored = i == 0 || is_js_terminator(s[i - 1]);
        let slot = match s[i] {
            '\'' => Some(0),
            '"' => Some(1),
            '`' => Some(2),
            _ => None,
        };
        if anchored
            && let Some(slot) = slot
            && let Some(j) = closes[slot].filter(|&j| j > i)
        {
            out.extend_from_slice(&s[i + 1..j]);
            i = j + 1;
            continue;
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

/// value.replace(/\\x/g, ch)
fn expand(s: &[char], letter: char, ch: char) -> Zeroizing<Vec<char>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        if s[i] == '\\' && s.get(i + 1) == Some(&letter) {
            out.push(ch);
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_never_reallocates_its_value() {
        let raw: Vec<char> = "\"\u{2713}\u{1F600}\\n\u{00fc}\"".chars().collect();
        let value = decode(&raw);
        assert_eq!(value.as_str(), "\u{2713}\u{1F600}\n\u{00fc}");
        assert_eq!(value.capacity(), (raw.len() - 2) * 4);
    }

    #[test]
    fn strip_quotes_pairs_each_opener_with_the_last_line_end_quote() {
        let s: Vec<char> = "'a\u{2028}'b'\u{2028}'c".chars().collect();
        let out: String = strip_quotes(&s).iter().collect();
        assert_eq!(out, "a\u{2028}'b\u{2028}'c");
    }
}
