//! direnv dotenv: a port of `Parse` in direnv v2.38.2 pkg/dotenv/parse.go, with its `LINE`
//! regex walked by hand. A value is the text direnv hands to expansion; a single-quoted
//! value is final. Go's regexp is leftmost-first, so a quoted value ends at the last quote
//! that leaves only whitespace and a comment after it.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, NodeKind, QuoteStyle};
use crate::dialect::{Dialect, ParseError};
use crate::finding::{Finding, FindingCode};
use crate::text::{LineIndex, Terminators, line_end, line_start, secret_utf8};
use crate::tile::{Layout, Scan, assemble};

const LAYOUT: Layout = Layout {
    dialect: Dialect::DirenvDotenv,
    mode: Terminators::Crlf,
    classify,
};

fn classify(line: &[u8]) -> NodeKind {
    match line.iter().find(|b| !is_space(**b)) {
        None => NodeKind::Blank,
        Some(b'#') => NodeKind::Comment,
        Some(_) => NodeKind::Skipped,
    }
}

/// The RE2 class `\s`.
fn is_space(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\x0C' | b'\r' | b' ')
}

fn skip_space(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    i
}

/// The quoted form of an assignment's value: how `parseValue` unwraps it.
#[derive(Clone, Copy)]
enum Form {
    Bare,
    Single,
    Double,
}

/// What the `LINE` regex captured: the export prefix, the key and the value, by position.
struct Captured {
    exported: bool,
    key: Range<usize>,
    value: Range<usize>,
}

/// One line, or the lines of a multi-line value joined with LF as direnv joins them, with
/// the source offset of each byte and one past the end.
struct Joined {
    text: Zeroizing<Vec<u8>>,
    offs: Vec<usize>,
}

pub(super) fn parse(text: &str) -> Result<Document, ParseError> {
    let src = text.as_bytes();
    let index = LineIndex::new(src, Terminators::Crlf);
    let refuse = |at: usize, code: FindingCode| ParseError::Refused {
        line: index.line_of(at),
        code,
    };
    let mut entries = Vec::new();
    let mut regions = Vec::new();
    let mut findings = Vec::new();
    // The quote and the lines of a multi-line value still open.
    let mut open: Option<(u8, Vec<Range<usize>>)> = None;
    for seg in segments(src) {
        if let Some((q, segs)) = open.as_mut() {
            segs.push(seg.clone());
            if text[seg].trim().as_bytes().last() == Some(&*q) {
                let segs = std::mem::take(segs);
                open = None;
                let joined = join(src, &segs);
                let first = segs[0].start;
                let last = segs[segs.len() - 1].clone();
                let span = line_start(src, first, Terminators::Crlf)
                    ..line_end(src, last.end - 1, Terminators::Crlf);
                if let Line::Assign(c) = capture(&joined.text) {
                    entries.push(entry(&joined, &index, span, &c, last.start));
                } else {
                    // A multi-line value the regex does not match is dropped without an error.
                    regions.push((span, NodeKind::Skipped));
                    findings.push(Finding {
                        line: index.line_of(first),
                        code: FindingCode::SkippedLine,
                    });
                }
            }
            continue;
        }
        let line = &text[seg.clone()];
        if let Some(q) = opens_multiline(line) {
            open = Some((q, vec![seg]));
            continue;
        }
        let joined = join(src, std::slice::from_ref(&seg));
        let span = line_start(src, seg.start, Terminators::Crlf)
            ..line_end(src, seg.end - 1, Terminators::Crlf);
        match capture(&joined.text) {
            Line::NoMatch => return Err(refuse(seg.start, FindingCode::InvalidLine)),
            Line::Blank => {}
            Line::Assign(c) => entries.push(entry(&joined, &index, span, &c, seg.start)),
        }
    }
    if let Some((_, segs)) = open {
        return Err(refuse(segs[0].start, FindingCode::UnterminatedQuote));
    }
    Ok(assemble(
        &LAYOUT,
        src.to_vec(),
        &index,
        Scan {
            entries,
            regions,
            findings,
        },
    ))
}

/// `linesRe.Split` on runs of CR and LF; the empty pieces it yields are whitespace lines.
fn segments(src: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, b) in src.iter().enumerate() {
        if matches!(b, b'\r' | b'\n') {
            if i > start {
                out.push(start..i);
            }
            start = i + 1;
        }
    }
    if start < src.len() {
        out.push(start..src.len());
    }
    out
}

/// The multi-line check of `Parse`: an assignment whose quote does not close on its line.
fn opens_multiline(line: &str) -> Option<u8> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    if trimmed.starts_with('#') {
        return None;
    }
    let sep = line.find(['=', ':'])?;
    if sep == 0 || sep + 1 >= line.len() {
        return None;
    }
    let after = line[sep + 1..].trim_start_matches([' ', '\t']).as_bytes();
    let q = *after.first()?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    let mut i = 1;
    while i < after.len() {
        if after[i] == b'\\' && after.get(i + 1) == Some(&q) {
            i += 2;
            continue;
        }
        if after[i] == q {
            return None;
        }
        i += 1;
    }
    Some(q)
}

fn join(src: &[u8], segs: &[Range<usize>]) -> Joined {
    let size = segs.iter().map(ExactSizeIterator::len).sum::<usize>() + segs.len();
    let mut text = Zeroizing::new(Vec::with_capacity(size));
    let mut offs = Vec::with_capacity(size + 1);
    for (n, seg) in segs.iter().enumerate() {
        if n > 0 {
            text.push(b'\n');
            offs.push(segs[n - 1].end);
        }
        text.extend_from_slice(&src[seg.clone()]);
        offs.extend(seg.clone());
    }
    offs.push(segs.last().map_or(0, |s| s.end));
    Joined { text, offs }
}

/// How one line, or one joined multi-line value, reads against the `LINE` regex.
enum Line {
    NoMatch,
    /// A blank or comment line.
    Blank,
    Assign(Captured),
}

fn capture(s: &[u8]) -> Line {
    let lf = s.iter().rposition(|b| *b == b'\n');
    let i = skip_space(s, 0);
    if i == s.len() {
        return Line::Blank;
    }
    if s[i] == b'#' {
        // The dot of #.* stops at LF, and no key starts with #.
        if lf.is_some_and(|l| l > i) {
            return Line::NoMatch;
        }
        return Line::Blank;
    }
    if s[i..].starts_with(b"export") && s.get(i + 6).is_some_and(|b| is_space(*b)) {
        let k = skip_space(s, i + 6);
        if let Some(c) = assignment(s, lf, k, true) {
            return Line::Assign(c);
        }
    }
    assignment(s, lf, i, false).map_or(Line::NoMatch, Line::Assign)
}

/// Key, separator, optional value, then the optional comment up to the end; `lf` is the
/// last LF of `s`, which a comment cannot reach past.
fn assignment(s: &[u8], lf: Option<usize>, k: usize, exported: bool) -> Option<Captured> {
    let mut ke = k;
    while ke < s.len() && (s[ke].is_ascii_alphanumeric() || matches!(s[ke], b'_' | b'.')) {
        ke += 1;
    }
    if ke == k {
        return None;
    }
    let eq = skip_space(s, ke);
    let v = if s.get(eq) == Some(&b'=') {
        skip_space(s, eq + 1)
    } else if s.get(ke) == Some(&b':') && s.get(ke + 1).is_some_and(|b| is_space(*b)) {
        skip_space(s, ke + 1)
    } else {
        return None;
    };
    value(s, lf, v).map(|value| Captured {
        exported,
        key: k..ke,
        value,
    })
}

/// The quoted alternatives are greedy stars, so the first closing quote tried is the last;
/// each try skips only the whitespace up to the next quote, which keeps the walk linear.
fn value(s: &[u8], lf: Option<usize>, v: usize) -> Option<Range<usize>> {
    if let Some(&q) = s.get(v).filter(|b| matches!(b, b'"' | b'\'')) {
        let mut c = s.len();
        while c > v + 1 {
            c -= 1;
            if s[c] == q && tail_ok(s, lf, c + 1) {
                return Some(v..c + 1);
            }
        }
    }
    let mut run = v;
    while run < s.len() && !is_space(s[run]) && s[run] != b'#' {
        run += 1;
    }
    if run > v && tail_ok(s, lf, run) {
        return Some(v..run);
    }
    tail_ok(s, lf, v).then_some(v..v)
}

fn tail_ok(s: &[u8], lf: Option<usize>, from: usize) -> bool {
    let j = skip_space(s, from);
    j == s.len() || (s[j] == b'#' && lf.is_none_or(|l| l < j))
}

fn entry(
    joined: &Joined,
    index: &LineIndex,
    span: Range<usize>,
    c: &Captured,
    last: usize,
) -> Entry {
    let raw = &joined.text[c.value.clone()];
    let (form, inner) = unwrap(raw);
    let value = match form {
        Form::Double => unescape(&expand_newlines(inner)),
        Form::Single | Form::Bare => secret_utf8(inner.to_vec()),
    };
    let quote = match form {
        Form::Bare => QuoteStyle::Bare,
        Form::Single => QuoteStyle::Single,
        Form::Double => QuoteStyle::Double,
    };
    let at = |j: usize| joined.offs[j];
    let value_span = if c.value.is_empty() {
        at(c.value.start)..at(c.value.start)
    } else {
        at(c.value.start)..at(c.value.end - 1) + 1
    };
    let first = at(0);
    Entry {
        key: String::from_utf8_lossy(&joined.text[c.key.clone()]).into_owned(),
        value,
        quote,
        concatenated: false,
        exported: c.exported,
        lines: LineSpan {
            first: index.line_of(first),
            last: index.line_of(last),
        },
        value_span,
        span,
        scope: None,
    }
}

/// `parseValue`: a value of one byte or none is kept; matching outer quotes are removed.
fn unwrap(raw: &[u8]) -> (Form, &[u8]) {
    if raw.len() <= 1 {
        return (Form::Bare, raw);
    }
    let inner = &raw[1..raw.len() - 1];
    match (raw[0], raw[raw.len() - 1]) {
        (b'\'', b'\'') => (Form::Single, inner),
        (b'"', b'"') => (Form::Double, inner),
        _ => (Form::Bare, raw),
    }
}

/// `expandNewLines`: every backslash-n, then every backslash-r, as two `ReplaceAll` passes.
fn expand_newlines(s: &[u8]) -> Zeroizing<Vec<u8>> {
    let pass = |s: &[u8], letter: u8, to: u8| {
        let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
        let mut i = 0;
        while i < s.len() {
            if s[i] == b'\\' && s.get(i + 1) == Some(&letter) {
                out.push(to);
                i += 2;
            } else {
                out.push(s[i]);
                i += 1;
            }
        }
        out
    };
    let once = pass(s, b'n', b'\n');
    pass(&once, b'r', b'\r')
}

/// `unescapeCharacters`: a backslash before any character but a dollar is dropped.
fn unescape(s: &[u8]) -> Zeroizing<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() && s[i + 1] != b'$' {
            out.push(s[i + 1]);
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    secret_utf8(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_walk_matches_the_line_grammar() {
        let ok = |s: &str| match capture(s.as_bytes()) {
            Line::Assign(c) => Some((s[c.key].to_owned(), s[c.value].to_owned(), c.exported)),
            _ => None,
        };
        assert_eq!(ok("A=1"), Some(("A".into(), "1".into(), false)));
        assert_eq!(
            ok("export A = 'x' # c"),
            Some(("A".into(), "'x'".into(), true))
        );
        assert_eq!(ok("A: v"), Some(("A".into(), "v".into(), false)));
        assert_eq!(ok("A=\"x\"y"), Some(("A".into(), "\"x\"y".into(), false)));
        assert_eq!(ok("export=1"), Some(("export".into(), "1".into(), false)));
        assert!(matches!(capture(b"A=x y"), Line::NoMatch));
        assert!(matches!(capture(b"A:v"), Line::NoMatch));
        assert!(matches!(capture(b" # c"), Line::Blank));
        assert_eq!(ok("A='x' 'y'"), Some(("A".into(), "'x' 'y'".into(), false)));
        assert_eq!(
            ok("A='x' # 'c'"),
            Some(("A".into(), "'x' # 'c'".into(), false))
        );
        assert_eq!(
            ok("A=\"x\n\"y\" # c"),
            Some(("A".into(), "\"x\n\"y\"".into(), false))
        );
    }

    #[test]
    fn double_quoted_escapes_unwrap_in_order() {
        let v = unescape(&expand_newlines(b"a\\nb\\\\c\\$d"));
        assert_eq!(v.as_str(), "a\nb\\c\\$d");
    }
}
