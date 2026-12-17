//! The JSON subset the vector file uses: objects in insertion order, arrays, ASCII strings
//! with no escapes, and non-negative integers. Written and read only by this test.

use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    Str(String),
    Num(u64),
}

impl Json {
    pub fn get(&self, key: &str) -> &Json {
        match self {
            Self::Object(fields) => fields
                .iter()
                .find(|(k, _)| k == key)
                .map_or_else(|| panic!("missing key {key}"), |(_, v)| v),
            other => panic!("not an object: {other:?}"),
        }
    }

    pub fn has(&self, key: &str) -> bool {
        match self {
            Self::Object(fields) => fields.iter().any(|(k, _)| k == key),
            other => panic!("not an object: {other:?}"),
        }
    }

    pub fn str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }

    pub fn num(&self) -> u64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }

    pub fn list(&self) -> &[Json] {
        match self {
            Self::Array(items) => items,
            other => panic!("not an array: {other:?}"),
        }
    }

    /// Two-space indent, one field per line, a final newline: one byte form per value.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, depth: usize) {
        let pad = "  ".repeat(depth + 1);
        let close = "  ".repeat(depth);
        match self {
            Self::Str(s) => {
                assert!(
                    s.bytes()
                        .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\'),
                    "vector strings are plain ASCII: {s}"
                );
                let _ = write!(out, "\"{s}\"");
            }
            Self::Num(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Array(items) if items.is_empty() => out.push_str("[]"),
            Self::Array(items) if items.iter().all(|i| !i.is_nested()) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    item.write(out, depth);
                }
                out.push(']');
            }
            Self::Array(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    out.push_str(&pad);
                    item.write(out, depth + 1);
                    end_line(out, i + 1 < items.len());
                }
                let _ = write!(out, "{close}]");
            }
            Self::Object(fields) => {
                out.push_str("{\n");
                for (i, (key, value)) in fields.iter().enumerate() {
                    let _ = write!(out, "{pad}\"{key}\": ");
                    value.write(out, depth + 1);
                    end_line(out, i + 1 < fields.len());
                }
                let _ = write!(out, "{close}}}");
            }
        }
    }

    fn is_nested(&self) -> bool {
        matches!(self, Self::Array(_) | Self::Object(_))
    }
}

fn end_line(out: &mut String, more: bool) {
    if more {
        out.push(',');
    }
    out.push('\n');
}

/// Builds an object from `(key, value)` pairs, keeping their order.
pub fn obj<const N: usize>(fields: [(&str, Json); N]) -> Json {
    Json::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

pub fn s(text: impl Into<String>) -> Json {
    Json::Str(text.into())
}

pub fn n(value: impl Into<u64>) -> Json {
    Json::Num(value.into())
}

pub fn parse(text: &str) -> Json {
    let mut p = Parser {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = p.value();
    p.space();
    assert_eq!(p.at, p.bytes.len(), "trailing bytes in the vector file");
    value
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.space();
        self.bytes[self.at]
    }

    fn eat(&mut self, byte: u8) {
        assert_eq!(
            self.peek(),
            byte,
            "expected {} at {}",
            char::from(byte),
            self.at
        );
        self.at += 1;
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Json::Str(self.string()),
            b'0'..=b'9' => self.number(),
            other => panic!("unexpected {} at {}", char::from(other), self.at),
        }
    }

    fn object(&mut self) -> Json {
        self.eat(b'{');
        let mut fields: Vec<(String, Json)> = Vec::new();
        if self.peek() == b'}' {
            self.at += 1;
            return Json::Object(fields);
        }
        loop {
            let key = self.string();
            assert!(fields.iter().all(|(k, _)| *k != key), "duplicate key {key}");
            self.eat(b':');
            let value = self.value();
            fields.push((key, value));
            if self.peek() == b',' {
                self.at += 1;
            } else {
                self.eat(b'}');
                return Json::Object(fields);
            }
        }
    }

    fn array(&mut self) -> Json {
        self.eat(b'[');
        let mut items = Vec::new();
        if self.peek() == b']' {
            self.at += 1;
            return Json::Array(items);
        }
        loop {
            items.push(self.value());
            if self.peek() == b',' {
                self.at += 1;
            } else {
                self.eat(b']');
                return Json::Array(items);
            }
        }
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let start = self.at;
        while self.bytes[self.at] != b'"' {
            assert_ne!(self.bytes[self.at], b'\\', "escapes are not used");
            self.at += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.at]).expect("UTF-8 string");
        self.at += 1;
        text.to_owned()
    }

    fn number(&mut self) -> Json {
        let start = self.at;
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_digit() {
            self.at += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.at]).expect("digits");
        Json::Num(text.parse().expect("u64"))
    }
}
