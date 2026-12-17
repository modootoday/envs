//! systemd `EnvironmentFile=`: a port of `parse_env_file_internal` in systemd v262.2
//! (src/basic/env-file.c), with the name check `exec_context_load_environment` applies.
//! Text after a closing quote goes on with the same value. A file too large for
//! `read_full_stream` and an assignment past the smallest `ARG_MAX` are refused.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, NodeKind, QuoteStyle};
use crate::dialect::{Dialect, ParseError};
use crate::finding::{Finding, FindingCode};
use crate::text::{LineIndex, Terminators, line_end, line_start};
use crate::tile::{Layout, Scan, assemble};

/// `READ_FULL_BYTES_MAX` in fileio.c: the longest file that always loads.
const FILE_MAX: usize = 64 * 1024 * 1024 - 1;

/// Past `FILE_MAX`, `read_full_stream` reads as far as its buffer's usable size, which the
/// allocator rounds up; 64 KiB covers the usual page sizes, and a longer file fails there.
const FILE_BAND: usize = 64 * 1024;

/// The longest `key=value` string that passes `env_assignment_is_valid` on every host: POSIX
/// sets `ARG_MAX` to at least 128 KiB and one byte is kept for the NUL.
const ASSIGNMENT_MAX: usize = 128 * 1024 - 1;

const LAYOUT: Layout = Layout {
    dialect: Dialect::Systemd,
    mode: Terminators::Crlf,
    classify,
};

fn classify(line: &[u8]) -> NodeKind {
    match line.iter().find(|b| !is_space(**b)) {
        None => NodeKind::Blank,
        Some(b'#' | b';') => NodeKind::Comment,
        Some(_) => NodeKind::Skipped,
    }
}

/// `WHITESPACE` in string-util.h.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// `NEWLINE` in string-util.h.
fn is_newline(b: u8) -> bool {
    matches!(b, b'\n' | b'\r')
}

/// `env_name_is_valid` in env-util.c: bash's name characters, no leading digit.
fn name_is_valid(key: &[u8]) -> bool {
    !key.is_empty()
        && !key[0].is_ascii_digit()
        && key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    PreKey,
    Key,
    PreValue,
    Value,
    ValueEscape,
    Single,
    Double,
    DoubleEscape,
    Comment,
    CommentEscape,
}

/// The assignment being read, by source offset.
struct Open {
    start: usize,
    /// Where an edit writes the value: the first value byte, and one past the last kept one.
    value_from: Option<usize>,
    value_to: Option<usize>,
    quote: QuoteStyle,
    /// A quote has closed, so any further value text is concatenated.
    closed: bool,
    /// The value is made of more than one part, such as a quoted part and a bare one.
    concatenated: bool,
}

#[allow(clippy::too_many_lines)]
pub(super) fn parse(text: &str) -> Result<Document, ParseError> {
    let src = text.as_bytes();
    let index = LineIndex::new(src, Terminators::Crlf);
    let refuse = |at: usize, code: FindingCode| ParseError::Refused {
        line: index.line_of(at),
        code,
    };
    if let Some(code) = size_refusal(src.len()) {
        return Err(refuse(0, code));
    }
    // read_full_stream refuses an embedded NUL when the caller wants no size back.
    if let Some(at) = src.iter().position(|b| *b == 0) {
        return Err(refuse(at, FindingCode::NulByte));
    }
    let mut out = Out {
        src,
        index: &index,
        entries: Vec::new(),
        regions: Vec::new(),
        findings: Vec::new(),
        too_long: None,
    };
    // One buffer as long as the input holds every value, so it never moves while filled.
    let mut value: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(src.len()));
    let mut key: Vec<u8> = Vec::new();
    let mut key_ws: Option<usize> = None;
    let mut value_ws: Option<usize> = None;
    let mut open: Option<Open> = None;
    let mut state = State::PreKey;
    for (p, &c) in src.iter().enumerate() {
        match state {
            State::PreKey => {
                if c == b'#' || c == b';' {
                    state = State::Comment;
                } else if !is_space(c) {
                    state = State::Key;
                    key_ws = None;
                    key.clear();
                    key.push(c);
                    open = Some(Open {
                        start: p,
                        value_from: None,
                        value_to: None,
                        quote: QuoteStyle::Bare,
                        closed: false,
                        concatenated: false,
                    });
                }
            }
            State::Key => {
                if is_newline(c) {
                    state = State::PreKey;
                    open = None;
                } else if c == b'=' {
                    state = State::PreValue;
                    value_ws = None;
                    value.clear();
                } else {
                    if !is_space(c) {
                        key_ws = None;
                    } else if key_ws.is_none() {
                        key_ws = Some(key.len());
                    }
                    key.push(c);
                }
            }
            State::PreValue => {
                let Some(o) = open.as_mut() else { continue };
                if is_newline(c) {
                    state = State::PreKey;
                    out.push(&chomp(&key, key_ws), &value, open.take(), p, p + 1);
                    continue;
                }
                if is_space(c) {
                    continue;
                }
                o.concatenated |= o.closed;
                let first = o.value_from.is_none();
                o.value_from.get_or_insert(p);
                match c {
                    b'\'' => {
                        state = State::Single;
                        if first {
                            o.quote = QuoteStyle::Single;
                        }
                    }
                    b'"' => {
                        state = State::Double;
                        if first {
                            o.quote = QuoteStyle::Double;
                        }
                    }
                    b'\\' => state = State::ValueEscape,
                    _ => {
                        state = State::Value;
                        value.push(c);
                        o.value_to = Some(p + 1);
                    }
                }
            }
            State::Value => {
                let Some(o) = open.as_mut() else { continue };
                if is_newline(c) {
                    state = State::PreKey;
                    if let Some(at) = value_ws {
                        value.truncate(at);
                    }
                    out.push(&chomp(&key, key_ws), &value, open.take(), p, p + 1);
                } else if c == b'\\' {
                    state = State::ValueEscape;
                    value_ws = None;
                } else {
                    if !is_space(c) {
                        value_ws = None;
                        o.value_to = Some(p + 1);
                    } else if value_ws.is_none() {
                        value_ws = Some(value.len());
                    }
                    value.push(c);
                }
            }
            State::ValueEscape => {
                state = State::Value;
                // An escaped line break is dropped, so the value goes on on the next line.
                if !is_newline(c) {
                    value.push(c);
                    if let Some(o) = open.as_mut() {
                        o.value_to = Some(p + 1);
                    }
                }
            }
            State::Single => {
                if c == b'\'' {
                    state = State::PreValue;
                    close_quote(open.as_mut(), p);
                } else {
                    value.push(c);
                }
            }
            State::Double => {
                if c == b'"' {
                    state = State::PreValue;
                    close_quote(open.as_mut(), p);
                } else if c == b'\\' {
                    state = State::DoubleEscape;
                } else {
                    value.push(c);
                }
            }
            State::DoubleEscape => {
                state = State::Double;
                if matches!(c, b'"' | b'\\' | b'`' | b'$') {
                    value.push(c);
                } else if c != b'\n' {
                    value.push(b'\\');
                    value.push(c);
                }
            }
            State::Comment => {
                if c == b'\\' {
                    state = State::CommentEscape;
                } else if is_newline(c) {
                    state = State::PreKey;
                }
            }
            State::CommentEscape => {
                state = if is_newline(c) {
                    State::PreKey
                } else {
                    State::Comment
                };
            }
        }
    }
    let pending = matches!(
        state,
        State::PreValue
            | State::Value
            | State::ValueEscape
            | State::Single
            | State::Double
            | State::DoubleEscape
    );
    if pending {
        if state == State::Value
            && let Some(at) = value_ws
        {
            value.truncate(at);
        }
        let end = src.len();
        // A quote left open at the end of the file runs to the end, so an edit replaces it all.
        let unclosed = matches!(state, State::Single | State::Double | State::DoubleEscape);
        if let Some(o) = open.as_mut().filter(|_| unclosed) {
            o.value_to = Some(end);
        }
        out.push(&chomp(&key, key_ws), &value, open.take(), end - 1, end);
    }
    if let Some(at) = out.too_long {
        return Err(refuse(at, FindingCode::AssignmentTooLong));
    }
    let Out {
        entries,
        regions,
        findings,
        ..
    } = out;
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

fn size_refusal(len: usize) -> Option<FindingCode> {
    if len > FILE_MAX + FILE_BAND {
        Some(FindingCode::FileTooLarge)
    } else if len > FILE_MAX {
        Some(FindingCode::Unconfirmed)
    } else {
        None
    }
}

fn chomp(key: &[u8], ws: Option<usize>) -> Vec<u8> {
    key[..ws.unwrap_or(key.len())].to_vec()
}

fn close_quote(open: Option<&mut Open>, p: usize) {
    if let Some(o) = open {
        o.closed = true;
        o.value_to = Some(p + 1);
    }
}

struct Out<'a> {
    src: &'a [u8],
    index: &'a LineIndex,
    entries: Vec<Entry>,
    regions: Vec<(Range<usize>, NodeKind)>,
    findings: Vec<Finding>,
    /// The start of the first assignment longer than `ASSIGNMENT_MAX`.
    too_long: Option<usize>,
}

impl Out<'_> {
    /// One push call: an entry when the name is valid, else a dropped assignment. `last` is a
    /// byte on the assignment's last line and `end` is one past the byte that ended it.
    fn push(&mut self, key: &[u8], value: &[u8], open: Option<Open>, last: usize, end: usize) {
        let Some(o) = open else { return };
        let span = line_start(self.src, o.start, Terminators::Crlf)
            ..line_end(self.src, end - 1, Terminators::Crlf);
        let lines = LineSpan {
            first: self.index.line_of(o.start),
            last: self.index.line_of(last),
        };
        if !name_is_valid(key) {
            self.regions.push((span, NodeKind::Skipped));
            self.findings.push(Finding {
                line: lines.first,
                code: FindingCode::InvalidKey,
            });
            return;
        }
        if key.len() + 1 + value.len() > ASSIGNMENT_MAX {
            self.too_long.get_or_insert(o.start);
            return;
        }
        let from = o.value_from.unwrap_or_else(|| {
            // No value byte: an edit writes right after the separator.
            self.src[o.start..]
                .iter()
                .position(|b| *b == b'=')
                .map_or(end, |i| o.start + i + 1)
        });
        let to = o.value_to.unwrap_or(from).max(from);
        let mut kept = Zeroizing::new(String::with_capacity(value.len()));
        kept.push_str(std::str::from_utf8(value).unwrap_or_default());
        self.entries.push(Entry {
            key: String::from_utf8_lossy(key).into_owned(),
            value: kept,
            quote: o.quote,
            concatenated: o.concatenated,
            exported: false,
            lines,
            value_span: from..to,
            span,
            scope: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_size_refusals_follow_read_full_stream() {
        assert_eq!(size_refusal(FILE_MAX), None);
        assert_eq!(size_refusal(FILE_MAX + 1), Some(FindingCode::Unconfirmed));
        assert_eq!(
            size_refusal(FILE_MAX + FILE_BAND),
            Some(FindingCode::Unconfirmed)
        );
        assert_eq!(
            size_refusal(FILE_MAX + FILE_BAND + 1),
            Some(FindingCode::FileTooLarge)
        );
    }
}
