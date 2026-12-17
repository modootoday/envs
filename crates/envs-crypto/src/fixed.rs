//! Deterministic sealing for the known-answer vectors in vectors/v5 only. Built only with the
//! "test-vectors" feature, which no binary enables: production seals always draw fresh nonces
//! and ephemeral keys from the operating system.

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
