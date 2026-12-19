use std::collections::BTreeMap;

use mlua::Value;

use crate::error::SandboxError;
use crate::secret::SecretHandle;

/// Bounded, host-owned representation of a value returned by a sandboxed Lua script.
#[derive(Clone, Debug, PartialEq)]
pub enum LuaValue {
    Nil,
    Bool(bool),
    Integer(i64),
    Number(f64),
    String(String),
    Array(Vec<Self>),
    Map(BTreeMap<String, Self>),
}

pub(crate) fn from_mlua(
    value: &Value,
    max_depth: usize,
    max_nodes: usize,
) -> Result<LuaValue, SandboxError> {
    let mut nodes = 0usize;
    convert(value, 0, max_depth, max_nodes, &mut nodes)
}

fn convert(
    value: &Value,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
    nodes: &mut usize,
) -> Result<LuaValue, SandboxError> {
    if depth > max_depth {
        return Err(SandboxError::OutputDepthExceeded { limit: max_depth });
    }
    *nodes += 1;
    if *nodes > max_nodes {
        return Err(SandboxError::OutputSizeExceeded { limit: max_nodes });
    }

    match value {
        Value::Nil => Ok(LuaValue::Nil),
        Value::Boolean(b) => Ok(LuaValue::Bool(*b)),
        Value::Integer(i) => Ok(LuaValue::Integer(*i)),
        Value::Number(n) => {
            if n.is_finite() {
                Ok(LuaValue::Number(*n))
            } else {
                Err(SandboxError::Runtime(
                    "non-finite number cannot be returned from sandbox".to_owned(),
                ))
            }
        }
        Value::String(s) => {
            let text = s
                .to_str()
                .map_err(|_| SandboxError::Runtime("non-UTF-8 string returned".to_owned()))?;
            Ok(LuaValue::String(text.to_owned()))
        }
        Value::Table(table) => convert_table(table, depth, max_depth, max_nodes, nodes),
        Value::UserData(ud) => {
            if ud.is::<SecretHandle>() {
                Err(SandboxError::Runtime(
                    "cannot return SecretRef from sandbox".to_owned(),
                ))
            } else {
                Err(SandboxError::Runtime(
                    "unsupported userdata return value".to_owned(),
                ))
            }
        }
        other => Err(SandboxError::Runtime(format!(
            "unsupported return value type: {}",
            other.type_name()
        ))),
    }
}

fn map_value_error(err: &mlua::Error) -> SandboxError {
    match err {
        mlua::Error::MemoryError(_) => SandboxError::MemoryLimitExceeded,
        other => SandboxError::Runtime(other.to_string()),
    }
}

fn convert_table(
    table: &mlua::Table,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
    nodes: &mut usize,
) -> Result<LuaValue, SandboxError> {
    let mut entries = Vec::new();
    let mut all_positive_ints = true;
    for pair in table.pairs::<Value, Value>() {
        if nodes.saturating_add(entries.len()).saturating_add(1) > max_nodes {
            return Err(SandboxError::OutputSizeExceeded { limit: max_nodes });
        }
        let (k, v) = pair.map_err(|e| map_value_error(&e))?;
        match &k {
            Value::Integer(i) if *i >= 1 => {}
            _ => all_positive_ints = false,
        }
        entries.push((k, v));
    }

    if entries.is_empty() {
        return Ok(LuaValue::Map(BTreeMap::new()));
    }

    let next_depth = depth + 1;
    if next_depth > max_depth {
        return Err(SandboxError::OutputDepthExceeded { limit: max_depth });
    }

    if all_positive_ints {
        let expected_len = i64::try_from(entries.len()).unwrap_or(i64::MAX);
        let mut sequential = vec![None; entries.len()];
        let mut is_dense_seq = true;
        for (k, v) in &entries {
            if let Value::Integer(i) = k
                && *i >= 1
                && *i <= expected_len
                && let Ok(slot) = usize::try_from(*i - 1)
                && sequential[slot].is_none()
            {
                sequential[slot] = Some(v);
                continue;
            }
            is_dense_seq = false;
            break;
        }
        if is_dense_seq {
            let mut out = Vec::with_capacity(sequential.len());
            for item in sequential.into_iter().flatten() {
                out.push(convert(item, next_depth, max_depth, max_nodes, nodes)?);
            }
            return Ok(LuaValue::Array(out));
        }
    }

    let mut map = BTreeMap::new();
    for (k, v) in entries {
        let key = match k {
            Value::String(s) => s
                .to_str()
                .map_err(|_| SandboxError::Runtime("non-UTF-8 table key".to_owned()))?
                .to_owned(),
            Value::Integer(i) => i.to_string(),
            other => {
                return Err(SandboxError::Runtime(format!(
                    "unsupported table key type: {}",
                    other.type_name()
                )));
            }
        };
        if map.contains_key(&key) {
            return Err(SandboxError::Runtime(format!(
                "duplicate stringified table key: {key}"
            )));
        }
        let converted = convert(&v, next_depth, max_depth, max_nodes, nodes)?;
        map.insert(key, converted);
    }
    Ok(LuaValue::Map(map))
}
