//! The decrypted structures of Appendix A: `payload` and `aliases`. Breaking their shape or
//! the section 2 text rules is a read failure.

use std::collections::BTreeMap;

use envs_core::cbor::{self, MapKey, Value};
use envs_core::rules::{valid_alias_name, valid_secret_name};
use zeroize::Zeroizing;

use crate::error::ReadError;

const MAX_LABEL_TEXT: usize = 255;

/// A decrypted secret version. Debug never shows the value.
pub struct Payload {
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
    pub labels: BTreeMap<String, String>,
    pub origin: Option<BTreeMap<String, String>>,
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Payload")
            .field("labels", &self.labels.len())
            .finish_non_exhaustive()
    }
}

fn text_map(map: &BTreeMap<String, String>) -> Value {
    Value::Map(
        map.iter()
            .map(|(k, v)| (MapKey(k.clone()), Value::Text(v.clone())))
            .collect(),
    )
}

/// The CBOR of a payload, in a buffer wiped on drop.
#[must_use]
pub fn encode(payload: &Payload) -> Zeroizing<Vec<u8>> {
    let value = Value::Array(vec![
        Value::Text(payload.name.clone()),
        Value::Bytes(payload.value.to_vec()),
        text_map(&payload.labels),
        payload.origin.as_ref().map_or(Value::Null, text_map),
    ]);
    let out = Zeroizing::new(cbor::encode(&value));
    wipe(value);
    out
}

/// Wipes the byte strings of a decoded or built value before it is dropped.
fn wipe(value: Value) {
    if let Value::Array(items) = value {
        for item in items {
            if let Value::Bytes(b) = item {
                drop(Zeroizing::new(b));
            }
        }
    }
}

fn decode_text_map(value: Value, labels: bool) -> Result<BTreeMap<String, String>, ReadError> {
    let Value::Map(map) = value else {
        return Err(ReadError::Content("expected a text map"));
    };
    let mut out = BTreeMap::new();
    for (key, item) in map {
        let Value::Text(text) = item else {
            return Err(ReadError::Content("a map value is not text"));
        };
        if labels && (key.0.len() > MAX_LABEL_TEXT || text.len() > MAX_LABEL_TEXT) {
            return Err(ReadError::Content("a label is longer than 255 bytes"));
        }
        out.insert(key.0, text);
    }
    Ok(out)
}

/// # Errors
/// `Content` for any deviation from Appendix A or the secret name grammar.
pub fn decode(bytes: &[u8]) -> Result<Payload, ReadError> {
    let value =
        cbor::decode(bytes).map_err(|_| ReadError::Content("payload is not deterministic CBOR"))?;
    let Value::Array(items) = value else {
        return Err(ReadError::Content("payload is not an array"));
    };
    if items.len() != 4 {
        wipe(Value::Array(items));
        return Err(ReadError::Content("payload is not four items"));
    }
    let mut it = items.into_iter();
    let (Some(name), Some(value), Some(labels), Some(origin)) =
        (it.next(), it.next(), it.next(), it.next())
    else {
        return Err(ReadError::Content("payload is not four items"));
    };
    let Value::Bytes(value) = value else {
        return Err(ReadError::Content("payload value is not a byte string"));
    };
    let value = Zeroizing::new(value);
    let Value::Text(name) = name else {
        return Err(ReadError::Content("payload name is not text"));
    };
    if !valid_secret_name(&name) {
        return Err(ReadError::Content(
            "payload name breaks the secret name grammar",
        ));
    }
    let labels = decode_text_map(labels, true)?;
    let origin = match origin {
        Value::Null => None,
        other => Some(decode_text_map(other, false)?),
    };
    Ok(Payload {
        name,
        value,
        labels,
        origin,
    })
}

#[must_use]
pub fn encode_aliases(aliases: &BTreeMap<String, u64>) -> Vec<u8> {
    cbor::encode(&Value::Map(
        aliases
            .iter()
            .map(|(k, v)| (MapKey(k.clone()), Value::Uint(*v)))
            .collect(),
    ))
}

/// # Errors
/// `Content` for any deviation from Appendix A or the alias name grammar.
pub fn decode_aliases(bytes: &[u8]) -> Result<BTreeMap<String, u64>, ReadError> {
    let value = cbor::decode(bytes)
        .map_err(|_| ReadError::Content("aliases are not deterministic CBOR"))?;
    let Value::Map(map) = value else {
        return Err(ReadError::Content("aliases are not a map"));
    };
    let mut out = BTreeMap::new();
    for (key, item) in map {
        let Value::Uint(n) = item else {
            return Err(ReadError::Content(
                "an alias target is not an unsigned integer",
            ));
        };
        if !valid_alias_name(&key.0) {
            return Err(ReadError::Content("an alias name breaks the alias grammar"));
        }
        out.insert(key.0, n);
    }
    Ok(out)
}
