//! Read-only primitives for version 4 catalogs (envs 0.x), catalog-v5 section 12.
//! Nothing here writes the version 4 format.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use subtle::ConstantTimeEq;

use crate::kdf::{V4_SCRYPT, hkdf32_salted, hmac_sha256, scrypt_v4};
use crate::{CryptoError, Key32, envelope};

const IV_LEN: usize = 12;

/// Opens a format 1 (AES-256-GCM) envelope. Only a 12-byte IV is accepted.
///
/// # Errors
/// `Format` for a malformed envelope, `Auth` for every authentication failure.
pub fn open(key: &Key32, blob: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let parsed = envelope::parse(blob)?;
    if parsed.format != envelope::FORMAT_V4 {
        return Err(CryptoError::Format("not a format 1 envelope"));
    }
    if parsed.nonce.len() != IV_LEN {
        return Err(CryptoError::Format("format 1 needs a 12-byte IV"));
    }
    let cipher =
        Aes256Gcm::new_from_slice(key.expose()).map_err(|_| CryptoError::Format("key length"))?;
    let nonce = Nonce::try_from(parsed.nonce).map_err(|_| CryptoError::Format("IV length"))?;
    let mut aad = Vec::with_capacity(parsed.header.len() + context.len());
    aad.extend_from_slice(parsed.header);
    aad.extend_from_slice(context);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: parsed.body,
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Auth)
}

/// How a version 4 data key wrap is unlocked. Debug output hides the secret.
pub enum Unlock<'a> {
    /// The 32-byte `ENVS_KEK`, already decoded from base64.
    Kek(&'a Key32),
    /// A recovery code as the user typed it.
    Recovery(&'a str),
}

impl std::fmt::Debug for Unlock<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kek(_) => f.write_str("Unlock::Kek([redacted])"),
            Self::Recovery(_) => f.write_str("Unlock::Recovery([redacted])"),
        }
    }
}

fn sextet(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// Decodes `ENVS_KEK`: exactly 32 bytes in standard base64 with padding (RFC 4648 section 4),
/// canonical, with nothing around it.
///
/// # Errors
/// `Input` for any other text; the error never repeats it.
pub fn decode_kek(text: &str) -> Result<Key32, CryptoError> {
    const REFUSED: CryptoError =
        CryptoError::Input("ENVS_KEK is not 32 bytes in standard base64 with padding");
    let bytes = text.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return Err(REFUSED);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut filled = 0usize;
    for &c in &bytes[..43] {
        acc = (acc << 6) | sextet(c).ok_or(REFUSED)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out[filled] = (acc >> bits).to_be_bytes()[3];
            filled += 1;
            acc &= (1 << bits) - 1;
        }
    }
    // 43 characters carry 258 bits; the last two must be zero in a canonical encoding.
    if acc != 0 {
        return Err(REFUSED);
    }
    Ok(Key32::from_bytes(*out))
}

/// An untrusted file may list many wraps; only this many unretired ones are tried.
pub const MAX_WRAPS_TRIED: usize = 16;

/// One row of the version 4 `dek_wraps` table.
#[derive(Debug, Clone, Copy)]
pub struct Wrap<'a> {
    pub wrap_id: &'a str,
    pub method: &'a str,
    pub salt: &'a [u8],
    pub n: u64,
    pub r: u32,
    pub p: u32,
    pub envelope: &'a [u8],
    /// `retired_at` is set; 0.x never unlocks such a wrap, and neither does the import.
    pub retired: bool,
}

/// Version 4 normalisation: upper-case, drop whitespace and `-`, I and L to 1, O to 0.
fn normalise_v4(code: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut out = Zeroizing::new(Vec::with_capacity(26));
    for ch in code.chars() {
        if crate::recovery::is_separator(ch) {
            continue;
        }
        let mapped = match ch.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        };
        let byte =
            u8::try_from(mapped).map_err(|_| CryptoError::Input("recovery code character"))?;
        if !crate::recovery::ALPHABET.contains(&byte) {
            return Err(CryptoError::Input("recovery code character"));
        }
        out.push(byte);
    }
    if out.is_empty() {
        return Err(CryptoError::Input("recovery code is empty"));
    }
    Ok(out)
}

/// Tries the unretired wraps of the matching method, at most 16; returns the data key from the
/// first that opens.
///
/// # Errors
/// `Auth` when no wrap opens. A wrap with another scrypt cost, a malformed envelope or a
/// plaintext that is not 32 bytes is skipped, and still counts toward the 16 tried.
pub fn unlock_dek(wraps: &[Wrap<'_>], unlock: &Unlock<'_>) -> Result<Key32, CryptoError> {
    let (method, secret) = match unlock {
        Unlock::Kek(kek) => ("kek", Zeroizing::new(kek.expose().to_vec())),
        Unlock::Recovery(code) => ("recovery", normalise_v4(code)?),
    };
    let live = wraps.iter().filter(|w| w.method == method && !w.retired);
    for wrap in live.take(MAX_WRAPS_TRIED) {
        let key = if method == "kek" {
            hkdf32_salted(Some(wrap.salt), &secret, b"envs:dek-wrap:v1")
        } else if (wrap.n, wrap.r, wrap.p) == V4_SCRYPT {
            scrypt_v4(&secret, wrap.salt, wrap.n, wrap.r, wrap.p)?
        } else {
            continue;
        };
        let context = format!("envs:dek-wrap:v1:{}:{}", wrap.method, wrap.wrap_id);
        if let Ok(plain) = open(&key, wrap.envelope, context.as_bytes())
            && let Ok(dek) = Key32::from_slice(&plain)
        {
            return Ok(dek);
        }
    }
    Err(CryptoError::Auth)
}

/// `HMAC-SHA256(HMAC-SHA256(DEK, "envs:key-name:v1"), NAME)`.
#[must_use]
pub fn name_mac(dek: &Key32, name: &str) -> [u8; 32] {
    let namespace = Zeroizing::new(hmac_sha256(dek.expose(), b"envs:key-name:v1"));
    hmac_sha256(namespace.as_slice(), name.as_bytes())
}

/// Whether `key_hash` is the name MAC of `name`, compared in constant time.
#[must_use]
pub fn name_mac_matches(dek: &Key32, name: &str, key_hash: &[u8; 32]) -> bool {
    bool::from(name_mac(dek, name).ct_eq(key_hash))
}

#[must_use]
pub fn item_context(source_id: &str, key_hash: &[u8; 32], revision_id: &str) -> Vec<u8> {
    let hex = crate::hex::lower(key_hash);
    format!("envs:item:v1:{source_id}:{hex}:{revision_id}").into_bytes()
}

/// Opens one item and splits `NAME=value`; refuses an item whose name MAC differs from `key_hash`.
///
/// # Errors
/// `Auth` when the item does not open, `Format` when it is not `NAME=value` or the MAC differs.
pub fn open_item(
    dek: &Key32,
    source_id: &str,
    key_hash: &[u8; 32],
    revision_id: &str,
    blob: &[u8],
) -> Result<(Zeroizing<String>, Zeroizing<Vec<u8>>), CryptoError> {
    let plain = open(dek, blob, &item_context(source_id, key_hash, revision_id))?;
    let split = plain
        .iter()
        .position(|&b| b == b'=')
        .ok_or(CryptoError::Format("an item is NAME=value"))?;
    let name = Zeroizing::new(
        std::str::from_utf8(&plain[..split])
            .map_err(|_| CryptoError::Format("an item name is UTF-8"))?
            .to_owned(),
    );
    if !name_mac_matches(dek, &name, key_hash) {
        return Err(CryptoError::Format(
            "the item name does not match its key hash",
        ));
    }
    Ok((name, Zeroizing::new(plain[split + 1..].to_vec())))
}

#[cfg(test)]
mod json;
#[cfg(test)]
mod tests;
