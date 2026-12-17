//! Deterministic CBOR vectors (section 2, RFC 8949 section 4.2.1): encodings a reader takes
//! and re-encodes byte for byte, and encodings it refuses.

use envs_core::cbor::{CborError, decode, encode};

use crate::fixture::{bytes_of, hex, unhex};
use crate::json::{Json, obj, s};

fn class(e: &CborError) -> &'static str {
    match e {
        CborError::Truncated => "truncated",
        CborError::Trailing => "trailing",
        CborError::NotDeterministic => "not-deterministic",
        CborError::Unsupported(_) => "unsupported",
        CborError::Utf8 => "utf8",
        CborError::DuplicateKey => "duplicate-key",
        CborError::TooDeep => "too-deep",
    }
}

fn accepted(what: &str, bytes: &[u8]) -> Json {
    let value = decode(bytes).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(encode(&value), bytes, "{what} does not re-encode");
    obj([("what", s(what)), ("cbor", hex(bytes))])
}

fn refused(why: &str, bytes: &[u8]) -> Json {
    let e = decode(bytes).expect_err(why);
    obj([
        ("why", s(why)),
        ("cbor", hex(bytes)),
        ("error", s(class(&e))),
    ])
}

const VALID: [(&str, &str); 13] = [
    ("uint 23 in the head", "17"),
    ("uint 24, one byte", "1818"),
    ("uint 255, one byte", "18ff"),
    ("uint 256, two bytes", "190100"),
    ("uint 65536, four bytes", "1a00010000"),
    ("uint 2^32, eight bytes", "1b0000000100000000"),
    ("empty byte string", "40"),
    ("empty text", "60"),
    ("empty array", "80"),
    ("null", "f6"),
    ("map keys shorter first", "a2616201626161 02"),
    ("map keys bytewise at equal length", "a2616101616202"),
    ("array of null and text", "82f66161"),
];

const INVALID: [(&str, &str); 22] = [
    ("uint 0 in one extra byte", "1800"),
    ("uint 23 in one extra byte", "1817"),
    ("uint 255 in two bytes", "1900ff"),
    ("uint 65535 in four bytes", "1a0000ffff"),
    ("uint 2^32 - 1 in eight bytes", "1b00000000ffffffff"),
    ("byte string length not shortest", "5801aa"),
    ("text length not shortest", "780161"),
    ("array length not shortest", "980100"),
    ("map keys out of length order", "a2626161016162 02"),
    ("map keys out of bytewise order", "a2616201616102"),
    ("map key repeated", "a2616101616102"),
    ("map key not text", "a10101"),
    ("indefinite array", "9f01ff"),
    ("indefinite byte string", "5f4101ff"),
    ("tag", "c06161"),
    ("negative integer", "20"),
    ("half float 1.0", "f93c00"),
    ("false", "f4"),
    ("text not UTF-8", "61ff"),
    ("trailing byte", "0100"),
    ("byte string shorter than its length", "4201"),
    ("reserved additional information 28", "1c"),
];

pub fn generate() -> Json {
    let clean = |text: &str| unhex(&text.replace(' ', ""));
    obj([
        (
            "valid",
            Json::Array(VALID.iter().map(|(w, h)| accepted(w, &clean(h))).collect()),
        ),
        (
            "invalid",
            Json::Array(INVALID.iter().map(|(w, h)| refused(w, &clean(h))).collect()),
        ),
    ])
}

pub fn check(section: &Json) {
    for c in section.get("valid").list() {
        assert_eq!(accepted(c.get("what").str(), &bytes_of(c.get("cbor"))), *c);
    }
    for c in section.get("invalid").list() {
        assert_eq!(refused(c.get("why").str(), &bytes_of(c.get("cbor"))), *c);
    }
}
