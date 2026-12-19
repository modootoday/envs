use std::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::SandboxError;

/// Canonical SHA-256 digest of a connector or layout profile script (`sha256:<hex>`).
#[derive(Clone, Copy, Eq)]
pub struct ScriptDigest([u8; 32]);

impl ScriptDigest {
    /// Parses a `sha256:<64 hex chars>` string.
    ///
    /// # Errors
    /// Returns [`SandboxError::DigestInvalid`] if the prefix, length, or hex characters are invalid.
    pub fn from_prefixed_hex(input: &str) -> Result<Self, SandboxError> {
        let Some(hex) = input.strip_prefix("sha256:") else {
            return Err(SandboxError::DigestInvalid);
        };
        let bytes = hex.as_bytes();
        if bytes.len() != 64 {
            return Err(SandboxError::DigestInvalid);
        }
        let mut out = [0u8; 32];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (idx, pair) in pairs.iter().enumerate() {
            let hi = hex_nibble(pair[0]).ok_or(SandboxError::DigestInvalid)?;
            let lo = hex_nibble(pair[1]).ok_or(SandboxError::DigestInvalid)?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Wraps a raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes the SHA-256 digest of raw script bytes.
    #[must_use]
    pub fn compute(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Self(hasher.finalize().into())
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as lowercase `sha256:<hex>`.
    #[must_use]
    pub fn to_prefixed_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(7 + 64);
        out.push_str("sha256:");
        for &byte in &self.0 {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Constant-time digest comparison.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl PartialEq for ScriptDigest {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl std::hash::Hash for ScriptDigest {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Debug for ScriptDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ScriptDigest({})", self.to_prefixed_hex())
    }
}

impl fmt::Display for ScriptDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_prefixed_hex())
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Policy governing scripts without an explicit pinned digest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScriptTrust {
    /// Require an explicit `sha256:<hex>` digest (the default).
    #[default]
    RequirePin,
    /// Allow unpinned local development scripts (`--trust-local`).
    ///
    /// If an expected digest is provided, it is still verified.
    TrustLocal,
}

/// Script bytes and provenance metadata submitted to [`crate::Sandbox`].
#[derive(Clone, Copy)]
pub struct ScriptSource<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
    pub expected_digest: Option<ScriptDigest>,
    pub trust: ScriptTrust,
}

impl fmt::Debug for ScriptSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptSource")
            .field("name", &self.name)
            .field("bytes_len", &self.bytes.len())
            .field("expected_digest", &self.expected_digest)
            .field("trust", &self.trust)
            .finish()
    }
}

impl<'a> ScriptSource<'a> {
    /// Constructs a script requiring an explicit pinned digest.
    #[must_use]
    pub const fn pinned(name: &'a str, bytes: &'a [u8], expected_digest: ScriptDigest) -> Self {
        Self {
            name,
            bytes,
            expected_digest: Some(expected_digest),
            trust: ScriptTrust::RequirePin,
        }
    }

    /// Constructs an unpinned script marked for explicit local trust.
    #[must_use]
    pub const fn trust_local(name: &'a str, bytes: &'a [u8]) -> Self {
        Self {
            name,
            bytes,
            expected_digest: None,
            trust: ScriptTrust::TrustLocal,
        }
    }
}

/// Verifies size, digest pinning/trust policy, and plain UTF-8 source text constraints.
///
/// Rejects binary chunks (`\x1bLua`, Luau bytecode headers, NUL bytes, invalid UTF-8) before the
/// script ever reaches the VM compiler.
pub(crate) fn verify_script<'a>(
    script: &'a ScriptSource<'a>,
    max_script_bytes: usize,
) -> Result<(&'a str, ScriptDigest), SandboxError> {
    if script.bytes.len() > max_script_bytes {
        return Err(SandboxError::ScriptTooLarge {
            limit: max_script_bytes,
            actual: script.bytes.len(),
        });
    }

    let actual = ScriptDigest::compute(script.bytes);
    match script.expected_digest {
        Some(expected) => {
            if !expected.ct_eq(&actual) {
                return Err(SandboxError::DigestMismatch {
                    expected: expected.to_prefixed_hex(),
                    actual: actual.to_prefixed_hex(),
                });
            }
        }
        None => {
            if script.trust != ScriptTrust::TrustLocal {
                return Err(SandboxError::UntrustedScript);
            }
        }
    }

    if is_binary_or_bytecode(script.bytes) {
        return Err(SandboxError::BytecodeRejected);
    }

    let text = std::str::from_utf8(script.bytes).map_err(|_| SandboxError::BytecodeRejected)?;
    Ok((text, actual))
}

fn is_binary_or_bytecode(bytes: &[u8]) -> bool {
    if bytes.contains(&0x00) {
        return true;
    }
    // Reject Lua bytecode header (ESC 0x1b), Luau bytecode headers/binary control bytes,
    // excluding ASCII whitespace (\t, \n, \r).
    match bytes.first().copied() {
        Some(0x64)
            if bytes
                .get(1)
                .is_some_and(|&v| v < 0x20 && !matches!(v, b'\t' | b'\n' | b'\r')) =>
        {
            true
        }
        Some(b) if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') => true,
        _ => false,
    }
}
