//! devcontainer-json: the `containerEnv` and `remoteEnv` objects of a `devcontainer.json`,
//! read as the Dev Containers CLI v0.93.0 reads the file: `jsonc.parse` of the whole text
//! (src/spec-node/configContainer.ts) with jsonc-parser 3.3.1. envs accepts only text that
//! parser reads without an error, trailing commas allowed, and keeps every byte of it.
//! Values are the strings before `${...}` substitution.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, NodeKind, QuoteStyle};
use crate::dialect::{Dialect, ParseError, RESERVED_KEY};
use crate::finding::{Finding, FindingCode};
use crate::text::{LineIndex, Terminators, line_end, split_lines};
use crate::tile::{Layout, Scan, assemble, line_span};

const LAYOUT: Layout = Layout {
    dialect: Dialect::DevcontainerJson,
    mode: Terminators::Crlf,
    classify,
};

/// The two objects that hold the environment (devcontainers/spec, devContainer.base.schema
/// .json), in the order their values apply: remoteEnv wins for the processes it reaches.
const SCOPES: [&str; 2] = ["containerEnv", "remoteEnv"];

/// Nesting beyond this is refused as unconfirmed: the reference parser recurses, so its
/// limit is the JavaScript stack, which envs cannot pin.
const MAX_DEPTH: usize = 512;

fn classify(_line: &[u8]) -> NodeKind {
    // The scanner places every byte itself; nothing reaches the gap path.
    NodeKind::Syntax
}

pub(crate) fn accepts_key(key: &str) -> bool {
    !key.is_empty() && !key.contains(['=', '\0'])
}

/// A JSON string literal for a value, quotes included, escaped as JSON requires: the quote,
/// the backslash and every control character.
pub(crate) fn json_string(value: &str) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 6 + 2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => {
                let n = u32::from(c) as usize;
                out.push_str("\\u00");
                out.push(char::from(HEX[n >> 4]));
                out.push(char::from(HEX[n & 15]));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    OpenBrace,
    CloseBrace,
    OpenBracket,
    CloseBracket,
    Colon,
    Comma,
    Str,
    Number,
    Keyword,
    Null,
    Eof,
}

#[derive(Clone)]
struct Token {
    kind: Kind,
    span: Range<usize>,
}

struct Fail {
    at: usize,
    code: FindingCode,
}

fn fail<T>(at: usize, code: FindingCode) -> Result<T, Fail> {
    Err(Fail { at, code })
}

struct Member {
    key: Range<usize>,
    value: Value,
}

struct Value {
    kind: Kind,
    span: Range<usize>,
    /// Members of an object at the top two levels; empty elsewhere.
    members: Vec<Member>,
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    tok: Token,
    /// Comment bytes, so the tiling can tell a comment line from JSON syntax.
    comments: Vec<Range<usize>>,
}

impl Parser<'_> {
    /// Scans the next token past whitespace, line breaks and comments.
    fn advance(&mut self) -> Result<(), Fail> {
        let s = self.s;
        loop {
            let Some(&b) = s.get(self.pos) else {
                self.tok = Token {
                    kind: Kind::Eof,
                    span: s.len()..s.len(),
                };
                return Ok(());
            };
            let start = self.pos;
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                b'/' if s.get(start + 1) == Some(&b'/') => {
                    let mut p = start + 2;
                    while p < s.len() && !matches!(s[p], b'\r' | b'\n') {
                        p += 1;
                    }
                    self.comments.push(start..p);
                    self.pos = p;
                }
                b'/' if s.get(start + 1) == Some(&b'*') => {
                    let close = s[start + 2..].windows(2).position(|w| w == b"*/");
                    let Some(close) = close else {
                        return fail(start, FindingCode::InvalidJson);
                    };
                    let end = start + 2 + close + 2;
                    self.comments.push(start..end);
                    self.pos = end;
                }
                _ => break,
            }
        }
        let start = self.pos;
        let b = self.s[start];
        let kind = match b {
            b'{' => Kind::OpenBrace,
            b'}' => Kind::CloseBrace,
            b'[' => Kind::OpenBracket,
            b']' => Kind::CloseBracket,
            b':' => Kind::Colon,
            b',' => Kind::Comma,
            b'"' => {
                self.pos = self.string(start)?;
                self.tok = Token {
                    kind: Kind::Str,
                    span: start..self.pos,
                };
                return Ok(());
            }
            b'-' | b'0'..=b'9' => {
                self.pos = number(self.s, start)?;
                self.tok = Token {
                    kind: Kind::Number,
                    span: start..self.pos,
                };
                return Ok(());
            }
            _ => {
                let mut p = start;
                while p < self.s.len() && unknown_content(self.s[p]) {
                    p += 1;
                }
                // A lone slash ends no run and is an unknown symbol too.
                let word = &self.s[start..p.max(start + 1)];
                let kind = match word {
                    b"true" | b"false" => Kind::Keyword,
                    b"null" => Kind::Null,
                    _ => return fail(start, FindingCode::InvalidJson),
                };
                self.pos = p;
                self.tok = Token {
                    kind,
                    span: start..p,
                };
                return Ok(());
            }
        };
        self.pos = start + 1;
        self.tok = Token {
            kind,
            span: start..self.pos,
        };
        Ok(())
    }

    /// The end of the string literal opening at start. A raw control character, a line
    /// break, an unknown escape or a short \u escape is an error of the reference scanner.
    fn string(&self, start: usize) -> Result<usize, Fail> {
        let s = self.s;
        let mut p = start + 1;
        loop {
            let Some(&b) = s.get(p) else {
                return fail(start, FindingCode::InvalidJson);
            };
            match b {
                b'"' => return Ok(p + 1),
                b'\\' => match s.get(p + 1) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => p += 2,
                    Some(b'u') => {
                        let hex = s.get(p + 2..p + 6);
                        if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
                            return fail(start, FindingCode::InvalidJson);
                        }
                        p += 6;
                    }
                    _ => return fail(start, FindingCode::InvalidJson),
                },
                0x00..=0x1F => return fail(start, FindingCode::InvalidJson),
                _ => p += 1,
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Fail> {
        let start = self.tok.span.start;
        if depth > MAX_DEPTH {
            return fail(start, FindingCode::Unconfirmed);
        }
        match self.tok.kind {
            Kind::OpenBrace => self.object(depth),
            Kind::OpenBracket => self.array(depth),
            Kind::Str | Kind::Number | Kind::Keyword | Kind::Null => {
                let value = Value {
                    kind: self.tok.kind,
                    span: self.tok.span.clone(),
                    members: Vec::new(),
                };
                self.advance()?;
                Ok(value)
            }
            _ => fail(start, FindingCode::InvalidJson),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Fail> {
        let start = self.tok.span.start;
        self.advance()?;
        let keep = depth <= 1;
        let mut members = Vec::new();
        let mut needs_comma = false;
        loop {
            match self.tok.kind {
                Kind::CloseBrace => break,
                Kind::Eof => return fail(self.tok.span.start, FindingCode::InvalidJson),
                Kind::Comma => {
                    if !needs_comma {
                        return fail(self.tok.span.start, FindingCode::InvalidJson);
                    }
                    self.advance()?;
                    if self.tok.kind == Kind::CloseBrace {
                        break;
                    }
                }
                _ if needs_comma => return fail(self.tok.span.start, FindingCode::InvalidJson),
                _ => {}
            }
            if self.tok.kind != Kind::Str {
                return fail(self.tok.span.start, FindingCode::InvalidJson);
            }
            let key = self.tok.span.clone();
            self.advance()?;
            if self.tok.kind != Kind::Colon {
                return fail(self.tok.span.start, FindingCode::InvalidJson);
            }
            self.advance()?;
            let value = self.value(depth + 1)?;
            if keep {
                members.push(Member { key, value });
            }
            needs_comma = true;
        }
        let end = self.tok.span.end;
        self.advance()?;
        Ok(Value {
            kind: Kind::OpenBrace,
            span: start..end,
            members,
        })
    }

    fn array(&mut self, depth: usize) -> Result<Value, Fail> {
        let start = self.tok.span.start;
        self.advance()?;
        let mut needs_comma = false;
        loop {
            match self.tok.kind {
                Kind::CloseBracket => break,
                Kind::Eof => return fail(self.tok.span.start, FindingCode::InvalidJson),
                Kind::Comma => {
                    if !needs_comma {
                        return fail(self.tok.span.start, FindingCode::InvalidJson);
                    }
                    self.advance()?;
                    if self.tok.kind == Kind::CloseBracket {
                        break;
                    }
                }
                _ if needs_comma => return fail(self.tok.span.start, FindingCode::InvalidJson),
                _ => {}
            }
            self.value(depth + 1)?;
            needs_comma = true;
        }
        let end = self.tok.span.end;
        self.advance()?;
        Ok(Value {
            kind: Kind::OpenBracket,
            span: start..end,
            members: Vec::new(),
        })
    }
}

/// jsonc-parser reads a keyword as the longest run of these, so truex is one bad symbol.
fn unknown_content(b: u8) -> bool {
    !matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'}' | b'[' | b']' | b'"' | b':' | b',' | b'/'
    )
}

/// The end of a number: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?, where a dot or an
/// exponent without digits is an error. A minus without a digit is an unknown symbol.
fn number(s: &[u8], start: usize) -> Result<usize, Fail> {
    let digit = |p: usize| s.get(p).is_some_and(u8::is_ascii_digit);
    let mut p = start;
    if s[p] == b'-' {
        p += 1;
        if !digit(p) {
            return fail(start, FindingCode::InvalidJson);
        }
    }
    if s[p] == b'0' {
        p += 1;
    } else {
        while digit(p) {
            p += 1;
        }
    }
    if s.get(p) == Some(&b'.') {
        p += 1;
        if !digit(p) {
            return fail(start, FindingCode::InvalidJson);
        }
        while digit(p) {
            p += 1;
        }
    }
    if matches!(s.get(p), Some(b'e' | b'E')) {
        p += 1;
        if matches!(s.get(p), Some(b'+' | b'-')) {
            p += 1;
        }
        if !digit(p) {
            return fail(start, FindingCode::InvalidJson);
        }
        while digit(p) {
            p += 1;
        }
    }
    Ok(p)
}

/// Decodes a string literal as JavaScript does, UTF-16 escapes paired into characters.
/// None when an escape leaves a lone surrogate, which no Rust string can hold.
fn decode(s: &[u8], span: &Range<usize>) -> Option<Zeroizing<String>> {
    let inner = &s[span.start + 1..span.end - 1];
    let mut out = Zeroizing::new(String::with_capacity(inner.len()));
    let text = std::str::from_utf8(inner).ok()?;
    let mut chars = text.char_indices();
    let mut pending: Option<u16> = None;
    while let Some((i, c)) = chars.next() {
        if c != '\\' {
            if pending.is_some() {
                return None;
            }
            out.push(c);
            continue;
        }
        let (_, e) = chars.next()?;
        if e != 'u' {
            if pending.is_some() {
                return None;
            }
            out.push(match e {
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            });
            continue;
        }
        let hex = text.get(i + 2..i + 6)?;
        for _ in 0..4 {
            chars.next();
        }
        let unit = u16::from_str_radix(hex, 16).ok()?;
        match (pending.take(), unit) {
            (None, 0xD800..=0xDBFF) => pending = Some(unit),
            (None, 0xDC00..=0xDFFF) => return None,
            (None, u) => out.push(char::from_u32(u32::from(u))?),
            (Some(high), 0xDC00..=0xDFFF) => {
                let code =
                    0x10000 + ((u32::from(high) - 0xD800) << 10) + (u32::from(unit) - 0xDC00);
                out.push(char::from_u32(code)?);
            }
            (Some(_), _) => return None,
        }
    }
    if pending.is_some() {
        return None;
    }
    Some(out)
}

fn blanks(s: &[u8], mut p: usize) -> usize {
    while matches!(s.get(p), Some(b' ' | b'\t')) {
        p += 1;
    }
    p
}

/// The offset past whitespace, line breaks and comments; the text parsed, so every comment
/// closes.
fn trivia(s: &[u8], mut p: usize) -> usize {
    loop {
        match s.get(p) {
            Some(b' ' | b'\t' | b'\r' | b'\n') => p += 1,
            Some(b'/') if s.get(p + 1) == Some(&b'/') => {
                p = line_end(s, p, Terminators::Crlf);
            }
            Some(b'/') if s.get(p + 1) == Some(&b'*') => {
                let close = s[p + 2..].windows(2).position(|w| w == b"*/");
                p = close.map_or(s.len(), |c| p + 2 + c + 2);
            }
            _ => return p,
        }
    }
}

/// The bytes a removal of the member takes: the member, any comments or line breaks before
/// its comma, the comma and the blanks after it, or its whole lines when nothing else
/// shares them.
fn member_span(s: &[u8], key: usize, value_end: usize) -> Range<usize> {
    let mut end = value_end;
    let p = trivia(s, end);
    if s.get(p) == Some(&b',') {
        end = blanks(s, p + 1);
    }
    // Only the blanks before the key are walked, so members sharing a long line stay linear.
    let mut first = key;
    while first > 0 && matches!(s[first - 1], b' ' | b'\t') {
        first -= 1;
    }
    let alone_before = first == 0 || matches!(s[first - 1], b'\r' | b'\n');
    let after = blanks(s, end);
    if alone_before && (after == s.len() || matches!(s[after], b'\r' | b'\n')) {
        return first..line_end(s, after, Terminators::Crlf);
    }
    key..end
}

#[allow(clippy::too_many_lines)]
pub(super) fn parse(text: &str) -> Result<Document, ParseError> {
    let src = text.as_bytes();
    let index = LineIndex::new(src, Terminators::Crlf);
    let refuse = |at: usize, code: FindingCode| ParseError::Refused {
        line: index.line_of(at),
        code,
    };
    let mut parser = Parser {
        s: src,
        pos: 0,
        tok: Token {
            kind: Kind::Eof,
            span: 0..0,
        },
        comments: Vec::new(),
    };
    let root = parser
        .advance()
        .and_then(|()| parser.value(0))
        .and_then(|root| {
            if parser.tok.kind == Kind::Eof {
                Ok(root)
            } else {
                fail(parser.tok.span.start, FindingCode::InvalidJson)
            }
        })
        .map_err(|f| refuse(f.at, f.code))?;
    if root.kind != Kind::OpenBrace {
        return Err(refuse(root.span.start, FindingCode::InvalidValue));
    }
    let mut entries = Vec::new();
    let mut placed: Vec<(Range<usize>, NodeKind)> = Vec::new();
    let mut findings = Vec::new();
    let mut winners: [Option<&Member>; 2] = [None, None];
    for member in &root.members {
        let Some(name) = decode(src, &member.key) else {
            continue;
        };
        if name.as_str() == RESERVED_KEY {
            // A top-level __proto__ object would become the prototype of the whole config.
            return Err(refuse(member.key.start, FindingCode::Unconfirmed));
        }
        let Some(slot) = SCOPES.iter().position(|s| *s == name.as_str()) else {
            continue;
        };
        // The last occurrence of a key wins in a JavaScript object; earlier ones are ignored.
        if let Some(earlier) = winners[slot].replace(member) {
            let span = earlier.key.start..earlier.value.span.end;
            findings.push(Finding {
                line: index.line_of(span.start),
                code: FindingCode::SkippedLine,
            });
            placed.push((span, NodeKind::Skipped));
        }
    }
    for (slot, scope) in SCOPES.iter().enumerate() {
        let Some(section) = winners[slot] else {
            continue;
        };
        if section.value.kind != Kind::OpenBrace {
            return Err(refuse(section.value.span.start, FindingCode::InvalidValue));
        }
        for member in &section.value.members {
            let at = member.key.start;
            let key =
                decode(src, &member.key).ok_or_else(|| refuse(at, FindingCode::Unconfirmed))?;
            if key.is_empty() {
                return Err(refuse(at, FindingCode::EmptyKey));
            }
            if key.contains(['=', '\0']) {
                return Err(refuse(at, FindingCode::InvalidKey));
            }
            let v = &member.value;
            let reserved = key.as_str() == RESERVED_KEY;
            match v.kind {
                Kind::Str => {}
                // null in remoteEnv means unset to the schema, but the CLI passes it on as
                // the text null; envs cannot confirm which reading holds.
                Kind::Null if slot == 1 => {
                    return Err(refuse(v.span.start, FindingCode::Unconfirmed));
                }
                _ if reserved => return Err(refuse(v.span.start, FindingCode::Unconfirmed)),
                _ => return Err(refuse(v.span.start, FindingCode::InvalidValue)),
            }
            let value = decode(src, &v.span)
                .ok_or_else(|| refuse(v.span.start, FindingCode::Unconfirmed))?;
            if value.contains('\0') {
                return Err(refuse(v.span.start, FindingCode::Unconfirmed));
            }
            if slot == 0 && value.chars().any(|c| c.is_ascii_control()) {
                findings.push(Finding {
                    line: index.line_of(v.span.start),
                    code: FindingCode::AlteredByTool,
                });
            }
            let span = member_span(src, at, v.span.end);
            entries.push(Entry {
                key: key.as_str().to_owned(),
                value,
                quote: QuoteStyle::Double,
                concatenated: false,
                exported: false,
                lines: line_span(&index, &span),
                value_span: v.span.clone(),
                span,
                scope: Some(scope),
            });
        }
    }
    let mut taken: Vec<Range<usize>> = entries
        .iter()
        .map(|e| e.span.clone())
        .chain(placed.iter().map(|(span, _)| span.clone()))
        .collect();
    taken.sort_by_key(|r| r.start);
    let mut comment = vec![false; src.len()];
    for range in &parser.comments {
        comment[range.clone()].fill(true);
    }
    let mut cursor = 0;
    for range in taken
        .iter()
        .cloned()
        .chain(std::iter::once(src.len()..src.len()))
    {
        if range.start > cursor {
            for piece in split_lines(src, cursor..range.start, Terminators::Crlf) {
                placed.push((piece.clone(), kind_of(src, &comment, piece)));
            }
        }
        cursor = cursor.max(range.end);
    }
    let doc = assemble(
        &LAYOUT,
        src.to_vec(),
        &index,
        Scan {
            entries,
            regions: placed,
            findings,
        },
    );
    Ok(doc)
}

/// Blank when only whitespace, Comment when every other byte is inside a comment, else
/// JSON syntax.
fn kind_of(src: &[u8], comment: &[bool], piece: Range<usize>) -> NodeKind {
    let mut kind = NodeKind::Blank;
    for i in piece {
        if matches!(src[i], b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if !comment[i] {
            return NodeKind::Syntax;
        }
        kind = NodeKind::Comment;
    }
    kind
}
