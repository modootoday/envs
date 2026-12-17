//! Fixed test material: every key, id, salt and nonce is SHA-256 of a public label, so the
//! generator is deterministic and no value is secret.

use envs_crypto::Key32;
use envs_crypto::hex::lower;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;

use crate::json::{Json, s};

pub const TIME: &str = "2026-12-16T21:00:00.000Z";

pub fn seed(label: &str) -> [u8; 32] {
    sha256(format!("envs v5 vectors: {label}").as_bytes())
}

pub fn take<const N: usize>(label: &str) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&seed(label)[..N]);
    out
}

pub fn key(label: &str) -> Key32 {
    Key32::from_bytes(seed(label))
}

/// A `UUIDv7` with the RFC 9562 version and variant bits set over label bytes.
pub fn uuid(label: &str) -> [u8; 16] {
    let mut id: [u8; 16] = take(label);
    id[6] = 0x70 | (id[6] & 0x0F);
    id[8] = 0x80 | (id[8] & 0x3F);
    id
}

pub struct Fixed {
    pub x25519_secret: [u8; 32],
    pub ed25519_seed: [u8; 32],
    pub identity: Identity,
}

pub fn identity(label: &str) -> Fixed {
    let x25519_secret = seed(&format!("{label}/x25519"));
    let ed25519_seed = seed(&format!("{label}/ed25519"));
    let identity = Identity::from_secrets(
        Key32::from_bytes(x25519_secret),
        &Key32::from_bytes(ed25519_seed),
    )
    .unwrap();
    Fixed {
        x25519_secret,
        ed25519_seed,
        identity,
    }
}

pub fn hex(bytes: &[u8]) -> Json {
    s(lower(bytes))
}

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

pub fn bytes_of(value: &Json) -> Vec<u8> {
    unhex(value.str())
}

pub fn array_of<const N: usize>(value: &Json) -> [u8; N] {
    bytes_of(value).try_into().unwrap()
}

pub fn key_of(value: &Json) -> Key32 {
    Key32::from_bytes(array_of(value))
}

pub fn u32_of(value: &Json) -> u32 {
    u32::try_from(value.num()).unwrap()
}
