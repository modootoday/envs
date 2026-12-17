//! envs 0.x: a port of parseEnv from the 0.x CLI (src/format/parse.ts, published as 0.6.0).

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, NodeKind, QuoteStyle};
use crate::dialect::Dialect;
use crate::finding::{Finding, FindingCode};
use crate::text::{Folded, LineIndex, Terminators, is_js_space, js_trim, secret_string};
use crate::tile::{Layout, Scan, assemble};

const LAYOUT: Layout = Layout {
    dialect: Dialect::Envs0,
    mode: Terminators::Crlf,
    classify,
};

fn classify(_line: &[u8]) -> NodeKind {
    // Every line of this dialect is classified by the scanner; nothing reaches the gap path.
    NodeKind::Skipped
}

struct Scanned {
    value: Zeroizing<String>,
    quote: QuoteStyle,
    edit: Range<usize>,
    next: usize,
    unterminated: bool,
}

pub(super) fn parse(text: &str) -> Document {
    let src = text.as_bytes();
    let folded = Folded::new(text);
    let c = &folded.chars;
    let n = folded.len();
    let index = LineIndex::new(src, Terminators::Crlf);
    let mut entries = Vec::new();
    let mut regions: Vec<(Range<usize>, NodeKind)> = Vec::new();
    let mut findings = Vec::new();
    let mut region = |from: usize, to: usize, kind: NodeKind| {
        regions.push((folded.bytes(&(from..to.min(n))), kind));
    };
    let mut i = 0;
    let mut line: u32 = 1;
    while i < n {
        let line_end = find_newline(c, i).unwrap_or(n);
        let next_line = (line_end + 1).min(n);
        let raw = &c[i..line_end];
        let trimmed = js_trim(raw);
        if trimmed.is_empty() || trimmed[0] == '#' {
            let kind = if trimmed.is_empty() {
                NodeKind::Blank
            } else {
                NodeKind::Comment
            };
            region(i, next_line, kind);
            i = next_line;
            line += 1;
            continue;
        }
        let mut refuse = |code: FindingCode, at: u32| findings.push(Finding { line: at, code });
        let lead = raw.iter().take_while(|ch| is_js_space(**ch)).count();
        let body = &raw[lead..];
        let prefix = export_prefix(body);
        let exported = prefix > 0;
        let after_export = &body[prefix..];
        let key_offset = i + lead + prefix;
        let (eq, key_chars) = match split_key(after_export) {
            Ok(found) => found,
            Err(code) => {
                refuse(code, line);
                region(i, next_line, NodeKind::Skipped);
                i = next_line;
                line += 1;
                continue;
            }
        };
        let mut cursor = key_offset + eq + 1;
        while cursor < n && (c[cursor] == ' ' || c[cursor] == '\t') {
            cursor += 1;
        }
        let scan = match c.get(cursor) {
            Some(q @ ('"' | '\'' | '`')) => scan_quoted(c, cursor, *q),
            _ => scan_bare(c, cursor),
        };
        if scan.unterminated {
            refuse(FindingCode::UnterminatedQuote, line);
            region(i, n, NodeKind::Skipped);
            break;
        }
        let end_line = line + count_newlines(&c[i..scan.next]);
        let after = find_newline(c, scan.next).map_or(n, |nl| nl + 1);
        if !rest_is_clean(c, scan.next) {
            refuse(FindingCode::TrailingContent, end_line);
            region(i, after, NodeKind::Skipped);
            i = after;
            line = end_line + 1;
            continue;
        }
        entries.push(Entry {
            key: key_chars.iter().collect(),
            value: scan.value,
            quote: scan.quote,
            concatenated: false,
            exported,
            lines: LineSpan {
                first: line,
                last: end_line,
            },
            value_span: folded.bytes(&scan.edit),
            span: folded.bytes(&(i..after)),
            scope: None,
        });
        i = after;
        line = end_line + 1;
    }
    assemble(
        &LAYOUT,
        src.to_vec(),
        &index,
        Scan {
            entries,
            regions,
            findings,
        },
    )
}

/// The position of the first = and the trimmed key before it, or why the line is refused.
fn split_key(after_export: &[char]) -> Result<(usize, &[char]), FindingCode> {
    let eq = after_export
        .iter()
        .position(|ch| *ch == '=')
        .ok_or(FindingCode::NotEnvLine)?;
    let key = js_trim(&after_export[..eq]);
    if key.is_empty() {
        return Err(FindingCode::EmptyKey);
    }
    let valid = key
        .iter()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'));
    if !valid {
        return Err(FindingCode::InvalidKey);
    }
    Ok((eq, key))
}

/// Length of a leading /^export\s+/ match, or 0.
fn export_prefix(body: &[char]) -> usize {
    let word: [char; 6] = ['e', 'x', 'p', 'o', 'r', 't'];
    if body.len() < 7 || body[..6] != word || !is_js_space(body[6]) {
        return 0;
    }
    6 + body[6..].iter().take_while(|ch| is_js_space(**ch)).count()
}

fn find_newline(c: &[char], from: usize) -> Option<usize> {
    c.get(from..)?
        .iter()
        .position(|ch| *ch == '\n')
        .map(|p| p + from)
}

fn count_newlines(c: &[char]) -> u32 {
    let count = c.iter().filter(|ch| **ch == '\n').count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn scan_quoted(c: &[char], start: usize, quote: char) -> Scanned {
    let mut i = start + 1;
    while i < c.len() && c[i] != quote {
        i += if c[i] == '\\' && i + 1 < c.len() {
            2
        } else {
            1
        };
    }
    if i >= c.len() {
        return Scanned {
            value: Zeroizing::new(String::new()),
            quote: QuoteStyle::Bare,
            edit: start..start,
            next: c.len(),
            unterminated: true,
        };
    }
    // Escape pairs stay as written, so the value is the body itself.
    let body = &c[start + 1..i];
    let (style, value) = match quote {
        '"' => (QuoteStyle::Double, expand_double(body)),
        '\'' => (QuoteStyle::Single, secret_string(body)),
        _ => (QuoteStyle::Backtick, secret_string(body)),
    };
    Scanned {
        value,
        quote: style,
        edit: start..i + 1,
        next: i + 1,
        unterminated: false,
    }
}

fn scan_bare(c: &[char], start: usize) -> Scanned {
    let mut i = start;
    while i < c.len() && c[i] != '\n' && c[i] != '#' {
        i += 1;
    }
    let slice = &c[start..i];
    let lead = slice.iter().take_while(|ch| is_js_space(**ch)).count();
    let trimmed = js_trim(slice);
    let edit = if trimmed.is_empty() {
        start..start
    } else {
        start + lead..start + lead + trimmed.len()
    };
    Scanned {
        value: secret_string(trimmed),
        quote: QuoteStyle::Bare,
        edit,
        next: i,
        unterminated: false,
    }
}

fn rest_is_clean(c: &[char], from: usize) -> bool {
    for ch in c.get(from..).unwrap_or(&[]) {
        match ch {
            '\n' | '#' => return true,
            ' ' | '\t' => {}
            _ => return false,
        }
    }
    true
}

/// raw.replace(/\\n/g, LF).replace(/\\r/g, CR)
fn expand_double(s: &[char]) -> Zeroizing<String> {
    let mut once: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        if s[i] == '\\' && s.get(i + 1) == Some(&'n') {
            once.push('\n');
            i += 2;
        } else {
            once.push(s[i]);
            i += 1;
        }
    }
    let mut out = Zeroizing::new(String::with_capacity(once.len() * 4));
    let mut j = 0;
    while j < once.len() {
        if once[j] == '\\' && once.get(j + 1) == Some(&'r') {
            out.push('\r');
            j += 2;
        } else {
            out.push(once[j]);
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_values_are_sized_before_they_are_filled() {
        let c: Vec<char> = "'\u{2713}x'".chars().collect();
        let scanned = scan_quoted(&c, 0, '\'');
        assert_eq!(scanned.value.capacity(), scanned.value.len());
        let body: Vec<char> = "a\\nb\u{2713}".chars().collect();
        let expanded = expand_double(&body);
        assert_eq!(expanded.as_str(), "a\nb\u{2713}");
        assert_eq!(expanded.capacity(), (body.len() - 1) * 4);
    }
}
