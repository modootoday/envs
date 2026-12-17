//! Deterministic sealing for the known-answer vectors in vectors/v5 only. Built only with the
//! "test-vectors" feature, which no binary enables: production seals always draw fresh nonces
//! and ephemeral keys from the operating system, and never derive a key outside the bounds.

use crate::kdf::{Argon2Cost, argon2id_with};
use crate::{CryptoError, Key32, envelope, hpke_wrap};

/// [`envelope::seal`] with a caller-chosen nonce.
///
/// # Errors
/// As [`envelope::seal`].
pub fn envelope_with_nonce(
    key: &Key32,
    key_epoch: u32,
    nonce: &[u8; 24],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    envelope::seal_with_nonce(key, key_epoch, nonce, plaintext, context)
}

/// Seals under any header bytes, so a refused vector can carry a tag that authenticates its
/// own malformed header and only the header checks of section 3 refuse it.
///
/// # Errors
/// As [`envelope::seal`].
pub fn envelope_with_header(
    key: &Key32,
    header: &[u8],
    nonce: &[u8; 24],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    envelope::seal_under_header(key, header.to_vec(), nonce, plaintext, context)
}

/// [`hpke_wrap::seal`] with the ephemeral key pair derived from `ikm_e` (RFC 9180 `DeriveKeyPair`).
///
/// # Errors
/// As [`hpke_wrap::seal`].
pub fn recipient_wrap_with_ikm_e(
    recipient_x25519: &[u8; 32],
    info: &[u8],
    key: &Key32,
    ikm_e: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    hpke_wrap::seal_with_ikm_e(recipient_x25519, info, key, ikm_e)
}

/// Argon2id without the section 7.2 bounds, so a refused vector can be sealed under a cost a
/// lenient reader would accept.
///
/// # Errors
/// When the Argon2 crate itself refuses the cost, for example p = 0.
pub fn argon2id_unbounded(
    input: &[u8],
    salt: &[u8],
    cost: Argon2Cost,
) -> Result<Key32, CryptoError> {
    let params = argon2::Params::new(cost.m_kib, cost.t, cost.p, Some(32))
        .map_err(|_| CryptoError::Params("Argon2id parameters"))?;
    argon2id_with(input, salt, params, &[])
}
