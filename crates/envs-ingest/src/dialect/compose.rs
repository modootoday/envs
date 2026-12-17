//! Compose: a port of the compose-go v2.18.0 dotenv parser (dotenv/parser.go, godotenv.go).
//! A value is the text compose-go hands to interpolation; a single-quoted value is final.
//! Template syntax errors fail the file, as compose-go substitutes while it parses. A key
//! with a non-ASCII letter or digit is refused: Go's Unicode tables are not reproduced here.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, NodeKind, QuoteStyle};
use crate::dialect::compose_template::{Template, check};
use crate::dialect::{Dialect, ParseError};
use crate::finding::{Finding, FindingCode};
use crate::text::{LineIndex, Terminators, line_end, line_start, secret_utf8};
use crate::tile::{Layout, Scan, assemble};

const LAYOUT: Layout = Layout {
    dialect: Dialect::Compose,
    mode: Terminators::Lf,
    classify,
};

const BOM: &str = "\u{FEFF}";

fn classify(line: &[u8]) -> NodeKind {
    let line = line.strip_prefix(BOM.as_bytes()).unwrap_or(line);
    let text = std::str::from_utf8(line).unwrap_or("?");
    match text.chars().find(|c| !c.is_whitespace()) {
        None => NodeKind::Blank,
        Some('#') => NodeKind::Comment,
        Some(_) => NodeKind::Skipped,
    }
}

/// `isSpace` in parser.go: whitespace that does not end a line.
fn is_inline_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\u{B}' | '\u{C}' | '\r' | ' ' | '\u{85}' | '\u{A0}'
    )
}

/// The RE2 class `\s` of the export regex.
fn is_re_space(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\x0C' | b'\r' | b' ')
}

fn skip_inline_space(text: &str, from: usize) -> usize {
    text[from..]
        .find(|c: char| !is_inline_space(c))
        .map_or(text.len(), |i| from + i)
}

/// `getStatementStart`: the next byte that is neither whitespace nor inside a comment.
fn statement_start(text: &str, mut pos: usize) -> Option<usize> {
    loop {
        pos += text[pos..].find(|c: char| !c.is_whitespace())?;
        if text.as_bytes()[pos] != b'#' {
            return Some(pos);
        }
        pos += text[pos..].find('\n')?;
    }
}

enum Stmt {
    Entry(Entry),
    /// A key with no value, taken from the environment; its whole-line span and line.
    Inherited(Range<usize>, u32),
}

impl Stmt {
    fn span(&self) -> &Range<usize> {
        match self {
            Self::Entry(e) => &e.span,
            Self::Inherited(span, _) => span,
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn parse(text: &str) -> Result<Document, ParseError> {
    let src = text.as_bytes();
    let index = LineIndex::new(src, Terminators::Lf);
    let refuse = |at: usize, code: FindingCode| ParseError::Refused {
        line: index.line_of(at),
        code,
    };
    let lines = |from: usize, to: usize| {
        line_start(src, from, Terminators::Lf)..line_end(src, to, Terminators::Lf)
    };
    let mut stmts = Vec::new();
    let mut pos = if text.starts_with(BOM) { BOM.len() } else { 0 };
    while let Some(start) = statement_start(text, pos) {
        let mut key_from = start;
        let exported = text[start..].starts_with("export")
            && src.get(start + 6).is_some_and(|b| is_re_space(*b));
        if exported {
            key_from = skip_inline_space(text, start + 6);
        }
        let key_src = &text[key_from..];
        if key_src.is_empty() {
            return Err(refuse(start, FindingCode::EmptyKey));
        }
        let mut term = None;
        for (i, c) in key_src.char_indices() {
            if is_inline_space(c) {
                continue;
            }
            match c {
                '=' | ':' | '\n' => {
                    term = Some((i, c == '\n'));
                    break;
                }
                '_' | '.' | '-' | '[' | ']' => {}
                c if c.is_ascii_alphanumeric() => {}
                // Rust's alphabetic and numeric sets hold Go's letters and numbers.
                c if !c.is_ascii() && (c.is_alphabetic() || c.is_numeric()) => {
                    return Err(refuse(key_from + i, FindingCode::Unconfirmed));
                }
                _ => return Err(refuse(key_from + i, FindingCode::InvalidKey)),
            }
        }
        // A file that ends right after the key inherits it, as a line of its own would.
        let (key_len, inherited) = term.unwrap_or((key_src.len(), true));
        let key = key_src[..key_len].trim_end_matches(char::is_whitespace);
        if key.is_empty() {
            return Err(refuse(start, FindingCode::EmptyKey));
        }
        if key.contains(' ') {
            return Err(refuse(start, FindingCode::InvalidKey));
        }
        let sep = key_from + key_len;
        let after = if term.is_some() { sep + 1 } else { sep };
        let cut = skip_inline_space(text, after);
        if inherited {
            let span = lines(start, sep.saturating_sub(1).max(start));
            stmts.push(Stmt::Inherited(span, index.line_of(start)));
            pos = cut;
            continue;
        }
        let quoted = src.get(cut).copied().filter(|q| matches!(q, b'"' | b'\''));
        let (value, quote, edit, last, next) = if let Some(q) = quoted {
            let close = closing_quote(src, cut, q)
                .ok_or_else(|| refuse(cut, FindingCode::UnterminatedQuote))?;
            let body = unescape_quotes(&src[cut + 1..close], q);
            let (value, quote) = if q == b'"' {
                (expand_escapes(&body), QuoteStyle::Double)
            } else {
                (secret_utf8(take(body)), QuoteStyle::Single)
            };
            (value, quote, cut..close + 1, close, close + 1)
        } else {
            let line_to = text[cut..].find('\n').map_or(text.len(), |i| cut + i);
            let seg = &text[cut..line_to];
            let seg = seg.find(" #").map_or(seg, |k| &seg[..k]);
            let seg = seg.trim_end_matches(char::is_whitespace);
            let value = Zeroizing::new(seg.to_owned());
            let next = (line_to + 1).min(text.len());
            (value, QuoteStyle::Bare, cut..cut + seg.len(), sep, next)
        };
        if quote != QuoteStyle::Single {
            match check(&value) {
                Template::Valid => {}
                Template::Invalid => return Err(refuse(cut, FindingCode::InvalidTemplate)),
                Template::Unconfirmed => return Err(refuse(cut, FindingCode::Unconfirmed)),
            }
        }
        stmts.push(Stmt::Entry(Entry {
            key: key.to_owned(),
            value,
            quote,
            concatenated: false,
            exported,
            lines: LineSpan {
                first: index.line_of(start),
                last: index.line_of(last),
            },
            value_span: edit,
            span: lines(start, last),
            scope: None,
        }));
        pos = next;
    }
    Ok(assemble(&LAYOUT, src.to_vec(), &index, group(stmts)))
}

/// Statements that share a line form one node: the first entry carries the lines, and any
/// later entry an empty span at their end. Inherited keys become skipped regions.
fn group(stmts: Vec<Stmt>) -> Scan {
    let mut entries: Vec<Entry> = Vec::new();
    let mut regions: Vec<Region> = Vec::new();
    let mut findings = Vec::new();
    let mut open: Option<Group> = None;
    let close = |open: Option<Group>, entries: &mut Vec<Entry>, regions: &mut Vec<Region>| {
        let Some((span, first)) = open else { return };
        if let Some(i) = first {
            for later in &mut entries[i + 1..] {
                later.span = span.end..span.end;
            }
            entries[i].span = span;
        } else {
            regions.push((span, NodeKind::Skipped));
        }
    };
    for stmt in stmts {
        let span = stmt.span().clone();
        let joins = open.as_ref().is_some_and(|(g, _)| span.start < g.end);
        if !joins {
            close(open.take(), &mut entries, &mut regions);
            open = Some((span.clone(), None));
        }
        let Some((g, first)) = open.as_mut() else {
            continue;
        };
        g.end = g.end.max(span.end);
        match stmt {
            Stmt::Entry(entry) => {
                first.get_or_insert(entries.len());
                entries.push(entry);
            }
            Stmt::Inherited(_, line) => findings.push(Finding {
                line,
                code: FindingCode::InheritedKey,
            }),
        }
    }
    close(open, &mut entries, &mut regions);
    Scan {
        entries,
        regions,
        findings,
    }
}

/// A run of statements sharing lines: its span and the index of its first entry.
type Group = (Range<usize>, Option<usize>);

type Region = (Range<usize>, NodeKind);

fn take(mut bytes: Zeroizing<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *bytes)
}

/// The scan of `extractVarValue`: the closing quote, skipping one escaped by a backslash.
fn closing_quote(src: &[u8], open: usize, q: u8) -> Option<usize> {
    let mut escaped = false;
    for (i, &c) in src.iter().enumerate().skip(open + 1) {
        if c != q {
            escaped = !escaped && c == b'\\';
            continue;
        }
        if !escaped {
            return Some(i);
        }
        escaped = false;
    }
    None
}

/// The body as `extractVarValue` collects it: a backslash before the quote is dropped, and
/// any other backslash is kept with the byte after it.
fn unescape_quotes(body: &[u8], q: u8) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
    let mut escaped = false;
    for &c in body {
        if c != q && !escaped && c == b'\\' {
            escaped = true;
            continue;
        }
        if escaped && c != q {
            out.push(b'\\');
        }
        escaped = false;
        out.push(c);
    }
    // A backslash right before the closing quote escapes it, so none is left pending here.
    out
}

/// `expandEscapes`: the escapes of `escapeSeqRegex`, through `strconv.UnquoteChar`.
fn expand_escapes(s: &[u8]) -> Zeroizing<String> {
    // No escape grows its text except a dollar, which stays two bytes.
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 >= s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let simple = match s[i + 1] {
            b'a' => Some(0x07),
            b'b' => Some(0x08),
            b'f' => Some(0x0C),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'v' => Some(0x0B),
            b'\\' => Some(b'\\'),
            b'"' => Some(b'"'),
            _ => None,
        };
        if let Some(byte) = simple {
            out.push(byte);
            i += 2;
            continue;
        }
        match s[i + 1] {
            // The regex matches it, but UnquoteChar refuses it, so it stays as written.
            b'c' => out.extend_from_slice(b"\\c"),
            b'$' => out.extend_from_slice(b"$$"),
            b'0' => {
                let mut j = i + 2;
                while j < s.len() && j < i + 5 && s[j].is_ascii_digit() {
                    j += 1;
                }
                let digits = &s[i + 2..j];
                if let Some(ch) = octal(digits) {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                } else {
                    // The rewritten match, without its 0, is what a failed unquote returns.
                    out.push(b'\\');
                    out.extend_from_slice(digits);
                }
                i = j;
                continue;
            }
            _ => {
                out.push(s[i]);
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    secret_utf8(take(out))
}

/// Three octal digits up to 255, as `UnquoteChar` reads them after the leading 0 is removed.
fn octal(digits: &[u8]) -> Option<char> {
    if digits.len() != 3 || !digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
        return None;
    }
    let v = digits
        .iter()
        .fold(0u32, |v, d| (v << 3) | u32::from(d - b'0'));
    if v > 255 {
        return None;
    }
    char::from_u32(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_follow_unquote_char() {
        let cases: [(&[u8], &str); 8] = [
            (b"a\\nb", "a\nb"),
            (b"\\$x", "$$x"),
            (b"\\0101", "A"),
            (b"\\0", "\\"),
            (b"\\012", "\\12"),
            (b"\\0400", "\\400"),
            (b"\\c\\q", "\\c\\q"),
            (b"\\0377", "\u{FF}"),
        ];
        for (input, want) in cases {
            assert_eq!(expand_escapes(input).as_str(), want, "{input:?}");
        }
    }

    #[test]
    fn quote_bodies_drop_only_the_escape_before_a_quote() {
        assert_eq!(
            unescape_quotes(b"a\\\"b\\\\c", b'"').as_slice(),
            b"a\"b\\\\c"
        );
        assert_eq!(closing_quote(b"\"a\\\"b\"", 0, b'"'), Some(5));
    }
}
