//! A strict reader for the vector files only: objects, arrays, strings without escapes other
//! than \n, \" and \\, and non-negative integers. Test code; never fed untrusted input.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Object(BTreeMap<String, Json>),
    Array(Vec<Json>),
    Str(String),
    Num(u64),
}

impl Json {
    pub fn get(&self, key: &str) -> &Json {
        match self {
            Self::Object(map) => map.get(key).unwrap_or_else(|| panic!("missing key {key}")),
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
}

pub fn parse(text: &str) -> Json {
    let mut p = Parser {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = p.value();
    p.space();
    assert_eq!(p.at, p.bytes.len(), "trailing bytes in vector file");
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

    fn eat(&mut self, byte: u8) {
        self.space();
        assert_eq!(
            self.bytes[self.at],
            byte,
            "expected {} at {}",
            char::from(byte),
            self.at
        );
        self.at += 1;
    }

    fn peek(&mut self) -> u8 {
        self.space();
        self.bytes[self.at]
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
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.at += 1;
            return Json::Object(map);
        }
        loop {
            let key = self.string();
            self.eat(b':');
            let value = self.value();
            assert!(map.insert(key, value).is_none(), "duplicate key");
            if self.peek() == b',' {
                self.at += 1;
            } else {
                self.eat(b'}');
                return Json::Object(map);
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
        let mut out = Vec::new();
        loop {
            let byte = self.bytes[self.at];
            self.at += 1;
            match byte {
                b'"' => return String::from_utf8(out).expect("UTF-8 string"),
                b'\\' => {
                    let escaped = self.bytes[self.at];
                    self.at += 1;
                    out.push(match escaped {
                        b'n' => b'\n',
                        b'"' => b'"',
                        b'\\' => b'\\',
                        other => panic!("unsupported escape \\{}", char::from(other)),
                    });
                }
                other => out.push(other),
            }
        }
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
