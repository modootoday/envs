//! Deterministic CBOR (RFC 8949 section 4.2.1) for the shapes catalog-v5 uses: unsigned
//! integers, byte and text strings, arrays, maps with text keys, and null. Anything else,
//! including tags, floats, negative integers and indefinite lengths, is refused.

use std::collections::BTreeMap;
use std::fmt;

const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Keys sorted by their encoded bytes, as deterministic CBOR requires.
    Map(BTreeMap<MapKey, Value>),
    Null,
}

/// A text map key, ordered by its deterministic encoding: shorter first, then bytewise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapKey(pub String);

impl Ord for MapKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.as_bytes().cmp(other.0.as_bytes()))
    }
}

impl PartialOrd for MapKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborError {
    Truncated,
    Trailing,
    NotDeterministic,
    Unsupported(u8),
    Utf8,
    DuplicateKey,
    TooDeep,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("CBOR ends early"),
            Self::Trailing => f.write_str("bytes after the CBOR value"),
            Self::NotDeterministic => f.write_str("CBOR is not in deterministic form"),
            Self::Unsupported(major) => write!(f, "CBOR item of major type {major} is not allowed"),
            Self::Utf8 => f.write_str("CBOR text is not valid UTF-8"),
            Self::DuplicateKey => f.write_str("CBOR map repeats a key"),
            Self::TooDeep => f.write_str("CBOR nests too deeply"),
        }
    }
}

impl std::error::Error for CborError {}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | u8::try_from(n).unwrap_or(0)),
        24..=0xFF => {
            out.push(m | 0x18);
            out.push(u8::try_from(n).unwrap_or(0));
        }
        0x100..=0xFFFF => {
            out.push(m | 0x19);
            out.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_be_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(m | 0x1a);
            out.extend_from_slice(&u32::try_from(n).unwrap_or(0).to_be_bytes());
        }
        _ => {
            out.push(m | 0x1b);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Encodes in deterministic form.
#[must_use]
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, value);
    out
}

fn encode_into(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Uint(n) => head(out, 0, *n),
        Value::Bytes(b) => {
            head(out, 2, len_u64(b.len()));
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            head(out, 3, len_u64(t.len()));
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, len_u64(items.len()));
            for item in items {
                encode_into(out, item);
            }
        }
        Value::Map(map) => {
            head(out, 5, len_u64(map.len()));
            for (key, item) in map {
                head(out, 3, len_u64(key.0.len()));
                out.extend_from_slice(key.0.as_bytes());
                encode_into(out, item);
            }
        }
        Value::Null => out.push(0xF6),
    }
}

/// Decodes one value and refuses trailing bytes and any non-deterministic encoding.
///
/// # Errors
/// On every deviation from the accepted subset.
pub fn decode(bytes: &[u8]) -> Result<Value, CborError> {
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.value(0)?;
    if reader.at != bytes.len() {
        return Err(CborError::Trailing);
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        let end = self.at.checked_add(n).ok_or(CborError::Truncated)?;
        let slice = self.bytes.get(self.at..end).ok_or(CborError::Truncated)?;
        self.at = end;
        Ok(slice)
    }

    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let first = self.take(1)?[0];
        let major = first >> 5;
        let info = first & 0x1F;
        let n = match info {
            0..=23 => u64::from(info),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(CborError::NotDeterministic);
                }
                v
            }
            25 => {
                let b = self.take(2)?;
                let v = u64::from(u16::from_be_bytes([b[0], b[1]]));
                if v <= 0xFF {
                    return Err(CborError::NotDeterministic);
                }
                v
            }
            26 => {
                let b = self.take(4)?;
                let v = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                if v <= 0xFFFF {
                    return Err(CborError::NotDeterministic);
                }
                v
            }
            27 => {
                let b = self.take(8)?;
                let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if v <= 0xFFFF_FFFF {
                    return Err(CborError::NotDeterministic);
                }
                v
            }
            _ => return Err(CborError::Unsupported(major)),
        };
        Ok((major, n))
    }

    fn len(n: u64) -> Result<usize, CborError> {
        usize::try_from(n).map_err(|_| CborError::Truncated)
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        if self.bytes.get(self.at) == Some(&0xF6) {
            self.at += 1;
            return Ok(Value::Null);
        }
        let (major, n) = self.head()?;
        match major {
            0 => Ok(Value::Uint(n)),
            2 => Ok(Value::Bytes(self.take(Self::len(n)?)?.to_vec())),
            3 => self.text(n).map(Value::Text),
            4 => {
                let count = Self::len(n)?;
                if count > self.bytes.len() - self.at {
                    return Err(CborError::Truncated);
                }
                // A claimed count only bounds the input left, so growth follows the items read.
                let mut items = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let count = Self::len(n)?;
                let mut map = BTreeMap::new();
                let mut previous: Option<MapKey> = None;
                for _ in 0..count {
                    let (key_major, key_len) = self.head()?;
                    if key_major != 3 {
                        return Err(CborError::Unsupported(key_major));
                    }
                    let key = MapKey(self.text(key_len)?);
                    if let Some(prev) = &previous {
                        match prev.cmp(&key) {
                            std::cmp::Ordering::Less => {}
                            std::cmp::Ordering::Equal => return Err(CborError::DuplicateKey),
                            std::cmp::Ordering::Greater => return Err(CborError::NotDeterministic),
                        }
                    }
                    previous = Some(key.clone());
                    let item = self.value(depth + 1)?;
                    map.insert(key, item);
                }
                Ok(Value::Map(map))
            }
            other => Err(CborError::Unsupported(other)),
        }
    }

    fn text(&mut self, n: u64) -> Result<String, CborError> {
        let raw = self.take(Self::len(n)?)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| CborError::Utf8)
    }
}

#[cfg(test)]
mod tests {
    use super::{CborError, MapKey, Value, decode, encode};
    use std::collections::BTreeMap;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8949_appendix_a_integers() {
        for (n, h) in [
            (0u64, "00"),
            (23, "17"),
            (24, "1818"),
            (100, "1864"),
            (1000, "1903e8"),
            (1_000_000, "1a000f4240"),
            (1_000_000_000_000, "1b000000e8d4a51000"),
        ] {
            assert_eq!(encode(&Value::Uint(n)), hex(h));
            assert_eq!(decode(&hex(h)).unwrap(), Value::Uint(n));
        }
    }

    #[test]
    fn strings_arrays_maps_null() {
        assert_eq!(encode(&Value::Text("IETF".into())), hex("6449455446"));
        assert_eq!(encode(&Value::Bytes(vec![1, 2, 3, 4])), hex("4401020304"));
        let arr = Value::Array(vec![
            Value::Uint(1),
            Value::Array(vec![Value::Uint(2), Value::Uint(3)]),
        ]);
        assert_eq!(encode(&arr), hex("8201820203"));
        let mut map = BTreeMap::new();
        map.insert(MapKey("bb".into()), Value::Uint(2));
        map.insert(MapKey("a".into()), Value::Null);
        let encoded = encode(&Value::Map(map.clone()));
        assert_eq!(encoded, hex("a26161f6626262 02".replace(' ', "").as_str()));
        assert_eq!(decode(&encoded).unwrap(), Value::Map(map));
    }

    #[test]
    fn non_deterministic_and_unsupported_inputs_are_refused() {
        assert_eq!(decode(&hex("1817")), Err(CborError::NotDeterministic));
        assert_eq!(decode(&hex("190017")), Err(CborError::NotDeterministic));
        assert_eq!(
            decode(&hex("a2626262016161 02".replace(' ', "").as_str())),
            Err(CborError::NotDeterministic)
        );
        assert_eq!(decode(&hex("a2616101616102")), Err(CborError::DuplicateKey));
        assert_eq!(
            decode(&hex("5f42010243030405ff")),
            Err(CborError::Unsupported(2))
        );
        assert_eq!(decode(&hex("c11a514b67b0")), Err(CborError::Unsupported(6)));
        assert_eq!(decode(&hex("20")), Err(CborError::Unsupported(1)));
        assert_eq!(decode(&hex("f93c00")), Err(CborError::Unsupported(7)));
        assert_eq!(decode(&hex("f5")), Err(CborError::Unsupported(7)));
        assert_eq!(decode(&hex("62c328")), Err(CborError::Utf8));
        assert_eq!(decode(&hex("0000")), Err(CborError::Trailing));
        assert_eq!(decode(&hex("9a7fffffff")), Err(CborError::Truncated));
        assert_eq!(decode(&hex("a10101")), Err(CborError::Unsupported(0)));
    }

    #[test]
    fn depth_is_capped() {
        let mut bytes = vec![0x81; 20];
        bytes.push(0x00);
        assert_eq!(decode(&bytes), Err(CborError::TooDeep));
    }
}
