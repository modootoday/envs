use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use mlua::{MetaMethod, UserData, UserDataFields, UserDataMethods};
use zeroize::Zeroizing;

use crate::error::SandboxError;

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);

const MAX_SECRET_NAME_LEN: usize = 256;

/// Metadata plus a zeroized byte buffer for one secret registered with the host.
#[derive(Clone)]
pub struct SecretEntry {
    name: String,
    version: u64,
    digest: String,
    value: Zeroizing<Vec<u8>>,
}

impl SecretEntry {
    /// Creates a new secret entry storing plaintext bytes inside a [`Zeroizing`] buffer.
    ///
    /// # Errors
    /// Returns [`SandboxError::Runtime`] if the secret name is empty, oversized, or contains NUL.
    pub fn new(
        name: impl Into<String>,
        version: u64,
        digest: impl Into<String>,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, SandboxError> {
        let name = name.into();
        if name.is_empty() || name.len() > MAX_SECRET_NAME_LEN || name.as_bytes().contains(&0) {
            return Err(SandboxError::Runtime("invalid secret name".to_owned()));
        }
        Ok(Self {
            name,
            version,
            digest: digest.into(),
            value: Zeroizing::new(value.into()),
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

impl fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEntry")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("digest", &self.digest)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Host-owned registry of zeroized secret bytes exposed to Lua solely through [`SecretHandle`].
#[derive(Clone)]
pub struct SecretStore {
    store_id: u64,
    entries: Vec<SecretEntry>,
    by_name: BTreeMap<String, usize>,
}

impl Default for SecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretStore {
    /// Creates an empty secret store with a fresh monotonic instance identifier.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store_id: NEXT_STORE_ID.fetch_add(1, Ordering::Relaxed),
            entries: Vec::new(),
            by_name: BTreeMap::new(),
        }
    }

    /// Inserts a secret entry into the store.
    ///
    /// # Errors
    /// Returns [`SandboxError::Runtime`] if a secret with the same name already exists.
    pub fn insert(&mut self, entry: SecretEntry) -> Result<(), SandboxError> {
        if self.by_name.contains_key(&entry.name) {
            return Err(SandboxError::Runtime(format!(
                "duplicate secret name `{}`",
                entry.name
            )));
        }
        let idx = self.entries.len();
        self.by_name.insert(entry.name.clone(), idx);
        self.entries.push(entry);
        Ok(())
    }

    /// Convenience builder method to insert a secret entry.
    ///
    /// # Errors
    /// Returns [`SandboxError::Runtime`] if the entry name is invalid or duplicated.
    pub fn with_secret(
        mut self,
        name: impl Into<String>,
        version: u64,
        digest: impl Into<String>,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, SandboxError> {
        self.insert(SecretEntry::new(name, version, digest, value)?)?;
        Ok(self)
    }

    /// Returns the number of registered secrets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no secrets are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns an opaque handle for `name`, if registered.
    #[must_use]
    pub fn handle_for(&self, name: &str) -> Option<SecretHandle> {
        let &idx = self.by_name.get(name)?;
        let entry = self.entries.get(idx)?;
        Some(SecretHandle {
            store_id: self.store_id,
            index: idx,
            name: entry.name.clone(),
            version: entry.version,
            digest: entry.digest.clone(),
        })
    }

    /// Returns opaque handles for every registered secret in sorted name order.
    #[must_use]
    pub fn handles(&self) -> Vec<SecretHandle> {
        self.by_name
            .values()
            .filter_map(|&idx| {
                self.entries.get(idx).map(|entry| SecretHandle {
                    store_id: self.store_id,
                    index: idx,
                    name: entry.name.clone(),
                    version: entry.version,
                    digest: entry.digest.clone(),
                })
            })
            .collect()
    }

    /// Resolves plaintext bytes for an opaque [`SecretHandle`] belonging to this store.
    ///
    /// # Errors
    /// Returns [`SandboxError::Runtime`] if the handle belongs to another store or is stale, or
    /// [`SandboxError::SecretNotFound`] if the index is absent.
    pub fn get_by_handle(&self, handle: &SecretHandle) -> Result<&[u8], SandboxError> {
        if handle.store_id != self.store_id {
            return Err(SandboxError::Runtime(
                "SecretRef handle does not belong to this invocation".to_owned(),
            ));
        }
        self.entries
            .get(handle.index)
            .filter(|entry| entry.name == handle.name)
            .map(|entry| entry.value.as_slice())
            .ok_or_else(|| SandboxError::SecretNotFound {
                name: handle.name.clone(),
            })
    }

    /// Resolves plaintext bytes by registered secret name.
    ///
    /// # Errors
    /// Returns [`SandboxError::SecretNotFound`] if no secret with that name exists.
    pub fn get_by_name(&self, name: &str) -> Result<&[u8], SandboxError> {
        let idx = self
            .by_name
            .get(name)
            .copied()
            .ok_or_else(|| SandboxError::SecretNotFound {
                name: name.to_owned(),
            })?;
        self.entries
            .get(idx)
            .map(|entry| entry.value.as_slice())
            .ok_or_else(|| SandboxError::SecretNotFound {
                name: name.to_owned(),
            })
    }

    /// Replaces any registered secret (raw UTF-8, JSON-escaped, base64, or percent-encoded)
    /// of at least `min_len` bytes occurring inside `text` with `<redacted>`, without copying
    /// matched secret bytes into the returned buffer.
    #[must_use]
    pub fn redact(&self, text: &str, min_len: usize) -> String {
        if text.is_empty() || self.entries.is_empty() {
            return text.to_owned();
        }
        let threshold = min_len.max(1);
        let mut needles: Vec<Zeroizing<String>> = Vec::new();
        for entry in &self.entries {
            let bytes = entry.value.as_slice();
            if bytes.is_empty() {
                continue;
            }
            if let Ok(raw) = std::str::from_utf8(bytes)
                && text == raw
            {
                return "<redacted>".to_owned();
            }
            if bytes.len() < threshold {
                continue;
            }

            let mut b64_std = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
            STANDARD.encode_string(bytes, &mut b64_std);
            needles.push(b64_std);

            let mut b64_url = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
            URL_SAFE_NO_PAD.encode_string(bytes, &mut b64_url);
            needles.push(b64_url);

            push_percent_variants(bytes, &mut needles);

            if let Ok(raw) = std::str::from_utf8(bytes) {
                if let Some(escaped) = json_escape_inner(raw)
                    && escaped.as_str() != raw
                    && !escaped.is_empty()
                {
                    needles.push(escaped);
                }
                needles.push(Zeroizing::new(raw.to_owned()));
            }
        }

        let mut spans: Vec<(usize, usize)> = Vec::new();
        for needle in &needles {
            if !needle.is_empty() {
                for (start, _) in text.match_indices(needle.as_str()) {
                    spans.push((start, start + needle.len()));
                }
            }
        }
        drop(needles);

        if spans.is_empty() {
            return text.to_owned();
        }

        spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            merged.push((start, end));
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for (start, end) in merged {
            if start > cursor {
                out.push_str(&text[cursor..start]);
            }
            out.push_str("<redacted>");
            cursor = end;
        }
        if cursor < text.len() {
            out.push_str(&text[cursor..]);
        }
        out
    }
}

impl fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretStore")
            .field("store_id", &self.store_id)
            .field("count", &self.entries.len())
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}

/// Immutable opaque `SecretRef` handle exposed to Lua. Holds metadata only; never secret bytes.
#[derive(Clone)]
pub struct SecretHandle {
    store_id: u64,
    index: usize,
    name: String,
    version: u64,
    digest: String,
}

impl SecretHandle {
    /// Name of the referenced secret.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Monotonic secret version recorded in the catalog.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Keyed digest identifying the secret version without revealing its value.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

impl fmt::Debug for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl UserData for SecretHandle {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("name", |_, this| Ok(this.name.clone()));
        fields.add_field_method_get("version", |_, this| Ok(this.version));
        fields.add_field_method_get("digest", |_, this| Ok(this.digest.clone()));
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, _, ()| Ok("<redacted>"));
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, _, (_k, _v): (mlua::Value, mlua::Value)| -> mlua::Result<()> {
                Err(mlua::Error::runtime("SecretRef is read-only"))
            },
        );
        methods.add_meta_method(
            MetaMethod::Concat,
            |_, _, _other: mlua::Value| -> mlua::Result<String> {
                Err(mlua::Error::runtime(
                    "SecretRef cannot be concatenated into Lua strings",
                ))
            },
        );
    }
}

fn json_escape_inner(raw: &str) -> Option<Zeroizing<String>> {
    let cap = raw.len().saturating_mul(6).saturating_add(2);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    serde_json::to_writer(&mut *buf, raw).ok()?;
    if buf.len() < 2 || buf.first() != Some(&b'"') || buf.last() != Some(&b'"') {
        return None;
    }
    buf.pop();
    buf.drain(0..1);
    let text = String::from_utf8(std::mem::take(&mut *buf)).ok()?;
    Some(Zeroizing::new(text))
}

fn push_percent_variants(bytes: &[u8], out: &mut Vec<Zeroizing<String>>) {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let has_reserved = bytes.iter().any(|&b| !is_rfc3986_unreserved(b));
    if !has_reserved {
        return;
    }
    for hex in [HEX_UPPER, HEX_LOWER] {
        let mut s = Zeroizing::new(String::with_capacity(bytes.len().saturating_mul(3)));
        for &b in bytes {
            if is_rfc3986_unreserved(b) {
                s.push(char::from(b));
            } else {
                s.push('%');
                s.push(char::from(hex[usize::from(b >> 4)]));
                s.push(char::from(hex[usize::from(b & 0x0f)]));
            }
        }
        out.push(s);
    }
}

const fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}
