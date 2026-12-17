//! Test helpers: a strict reader for the corpus JSON and the corpus location.

#![allow(dead_code)]

use std::path::PathBuf;

/// A JSON value; objects keep their field order.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(items) => items,
            other => panic!("expected an array, found {other:?}"),
        }
    }

    pub fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected a string, found {other:?}"),
        }
    }

    pub fn num(&self) -> i64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("expected a number, found {other:?}"),
        }
    }

    pub fn bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected a boolean, found {other:?}"),
        }
    }
}

/// Parses a whole document; anything malformed or trailing panics.
pub fn parse(text: &str) -> Json {
    let chars: Vec<char> = text.chars().collect();
    let mut p = Parser { c: &chars, i: 0 };
    let value = p.value();
    p.ws();
    assert_eq!(p.i, chars.len(), "trailing text in JSON");
    value
}

struct Parser<'a> {
    c: &'a [char],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.c.len() && matches!(self.c[self.i], ' ' | '\n' | '\t' | '\r') {
            self.i += 1;
        }
    }

    fn eat(&mut self, ch: char) {
        assert_eq!(
            self.c.get(self.i),
            Some(&ch),
            "expected {ch:?} at {}",
            self.i
        );
        self.i += 1;
    }

    fn literal(&mut self, word: &str, value: Json) -> Json {
        for ch in word.chars() {
            self.eat(ch);
        }
        value
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.c.get(self.i) {
            Some('{') => self.object(),
            Some('[') => self.array(),
            Some('"') => Json::Str(self.string()),
            Some('t') => self.literal("true", Json::Bool(true)),
            Some('f') => self.literal("false", Json::Bool(false)),
            Some('n') => self.literal("null", Json::Null),
            Some(c) if *c == '-' || c.is_ascii_digit() => self.number(),
            other => panic!("unexpected {other:?} at {}", self.i),
        }
    }

    fn object(&mut self) -> Json {
        self.eat('{');
        let mut fields = Vec::new();
        self.ws();
        if self.c.get(self.i) == Some(&'}') {
            self.i += 1;
            return Json::Obj(fields);
        }
        loop {
            self.ws();
            let key = self.string();
            self.ws();
            self.eat(':');
            let value = self.value();
            fields.push((key, value));
            self.ws();
            if self.c.get(self.i) == Some(&',') {
                self.i += 1;
                continue;
            }
            self.eat('}');
            return Json::Obj(fields);
        }
    }

    fn array(&mut self) -> Json {
        self.eat('[');
        let mut items = Vec::new();
        self.ws();
        if self.c.get(self.i) == Some(&']') {
            self.i += 1;
            return Json::Arr(items);
        }
        loop {
            items.push(self.value());
            self.ws();
            if self.c.get(self.i) == Some(&',') {
                self.i += 1;
                continue;
            }
            self.eat(']');
            return Json::Arr(items);
        }
    }

    fn number(&mut self) -> Json {
        let start = self.i;
        if self.c[self.i] == '-' {
            self.i += 1;
        }
        while self.i < self.c.len() && self.c[self.i].is_ascii_digit() {
            self.i += 1;
        }
        let text: String = self.c[start..self.i].iter().collect();
        Json::Num(text.parse().expect("integer"))
    }

    fn hex4(&mut self) -> u32 {
        let text: String = self.c[self.i..self.i + 4].iter().collect();
        self.i += 4;
        u32::from_str_radix(&text, 16).expect("hex escape")
    }

    fn string(&mut self) -> String {
        self.eat('"');
        let mut out = String::new();
        loop {
            let ch = self.c[self.i];
            self.i += 1;
            match ch {
                '"' => return out,
                '\\' => {
                    let esc = self.c[self.i];
                    self.i += 1;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.hex4();
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                self.eat('\\');
                                self.eat('u');
                                let lo = self.hex4();
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            out.push(char::from_u32(code).expect("scalar value"));
                        }
                        other => panic!("bad escape {other:?}"),
                    }
                }
                c if (c as u32) < 0x20 => panic!("raw control character in JSON string"),
                c => out.push(c),
            }
        }
    }
}

pub fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/layouts")
}
