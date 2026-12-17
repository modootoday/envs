//! The ENVC envelope. Version 5 writes and reads format 2 (XChaCha20-Poly1305) only;
//! format 1 is parsed here but opened only by the v4 reader.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use zeroize::Zeroizing;

use crate::{CryptoError, Key32, random};

pub const MAGIC: &[u8; 4] = b"ENVC";
pub const FORMAT_V5: u8 = 2;
pub const FORMAT_V4: u8 = 1;
const NONCE_V5: usize = 24;
const TAG: usize = 16;
const FIXED: usize = 4 + 1 + 4 + 1;

/// A parsed envelope. `header` is every byte before the ciphertext; it is part of the AAD.
#[derive(Debug, Clone, Copy)]
pub struct Parsed<'a> {
    pub format: u8,
    pub key_epoch: u32,
    pub nonce: &'a [u8],
    pub header: &'a [u8],
    pub body: &'a [u8],
}

/// # Errors
/// When the bytes are not an envelope or are too short for their declared nonce and tag.
pub fn parse(blob: &[u8]) -> Result<Parsed<'_>, CryptoError> {
    if blob.len() < FIXED || &blob[..4] != MAGIC {
        return Err(CryptoError::Format("not an ENVC envelope"));
    }
    let format = blob[4];
    let key_epoch = u32::from_be_bytes([blob[5], blob[6], blob[7], blob[8]]);
    let nonce_len = usize::from(blob[9]);
    let header_len = FIXED + nonce_len;
    if blob.len() < header_len + TAG {
        return Err(CryptoError::Format(
            "envelope too short for its nonce and tag",
        ));
    }
    Ok(Parsed {
        format,
        key_epoch,
        nonce: &blob[FIXED..header_len],
        header: &blob[..header_len],
        body: &blob[header_len..],
    })
}

fn aad(header: &[u8], context: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(header.len() + context.len());
    out.extend_from_slice(header);
    out.extend_from_slice(context);
    out
}

/// Seals with a fresh random nonce.
///
/// # Errors
/// When the random source fails.
pub fn seal(
    key: &Key32,
    key_epoch: u32,
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce: [u8; NONCE_V5] = random::bytes()?;
    seal_with_nonce(key, key_epoch, &nonce, plaintext, context)
}

/// Seals with a caller-chosen nonce. Crate-private, so no caller outside can reuse a nonce;
/// only the "test-vectors" feature re-exports it, for known-answer vectors.
///
/// # Errors
/// When the AEAD refuses the input, which happens only for absurd lengths.
pub(crate) fn seal_with_nonce(
    key: &Key32,
    key_epoch: u32,
    nonce: &[u8; NONCE_V5],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut header = Vec::with_capacity(FIXED + NONCE_V5);
    header.extend_from_slice(MAGIC);
    header.push(FORMAT_V5);
    header.extend_from_slice(&key_epoch.to_be_bytes());
    header.push(24);
    header.extend_from_slice(nonce);
    seal_under_header(key, header, nonce, plaintext, context)
}

/// Seals under the given header bytes, which the tag authenticates as they stand. Only
/// [`seal_with_nonce`] and the "test-vectors" feature call it.
///
/// # Errors
/// When the AEAD refuses the input, which happens only for absurd lengths.
pub(crate) fn seal_under_header(
    key: &Key32,
    mut header: Vec<u8>,
    nonce: &[u8; NONCE_V5],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose())
        .map_err(|_| CryptoError::Format("key length"))?;
    let body = cipher
        .encrypt(
            &XNonce::try_from(&nonce[..]).map_err(|_| CryptoError::Format("nonce length"))?,
            Payload {
                msg: plaintext,
                aad: &aad(&header, context),
            },
        )
        .map_err(|_| CryptoError::Format("plaintext too long"))?;
    header.extend_from_slice(&body);
    Ok(header)
}

/// Opens a format 2 envelope. Any other format or nonce length is refused.
///
/// # Errors
/// `Auth` for every failure, malformed or not authentic: section 3 makes it one error.
pub fn open(
    key: &Key32,
    blob: &[u8],
    context: &[u8],
) -> Result<(u32, Zeroizing<Vec<u8>>), CryptoError> {
    let parsed = parse(blob).map_err(|_| CryptoError::Auth)?;
    if parsed.format != FORMAT_V5 || parsed.nonce.len() != NONCE_V5 {
        return Err(CryptoError::Auth);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose()).map_err(|_| CryptoError::Auth)?;
    let nonce = XNonce::try_from(parsed.nonce).map_err(|_| CryptoError::Auth)?;
    let plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: parsed.body,
                aad: &aad(parsed.header, context),
            },
        )
        .map_err(|_| CryptoError::Auth)?;
    Ok((parsed.key_epoch, Zeroizing::new(plain)))
}

#[cfg(test)]
mod tests {
    use super::{open, seal, seal_with_nonce};
    use crate::{CryptoError, Key32};
    use zeroize::Zeroizing;

    fn key(byte: u8) -> Key32 {
        Key32::from_bytes([byte; 32])
    }

    #[test]
    fn round_trip_keeps_epoch_and_bytes() {
        let blob = seal(&key(1), 7, b"value", b"ctx").unwrap();
        assert_eq!(
            open(&key(1), &blob, b"ctx").unwrap(),
            (7, Zeroizing::new(b"value".to_vec()))
        );
    }

    #[test]
    fn wrong_key_context_or_bytes_is_one_error() {
        let blob = seal(&key(1), 1, b"value", b"ctx").unwrap();
        assert_eq!(open(&key(2), &blob, b"ctx"), Err(CryptoError::Auth));
        assert_eq!(open(&key(1), &blob, b"other"), Err(CryptoError::Auth));
        let mut flipped = blob.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert_eq!(open(&key(1), &flipped, b"ctx"), Err(CryptoError::Auth));
        let mut epoch = blob;
        epoch[8] ^= 1;
        assert_eq!(open(&key(1), &epoch, b"ctx"), Err(CryptoError::Auth));
    }

    #[test]
    fn format_one_and_short_nonce_are_refused() {
        let mut blob = seal_with_nonce(&key(1), 0, &[9; 24], b"v", b"c").unwrap();
        blob[4] = 1;
        assert_eq!(open(&key(1), &blob, b"c"), Err(CryptoError::Auth));
        assert_eq!(open(&key(1), b"ENVC", b"c"), Err(CryptoError::Auth));
    }

    #[test]
    fn fixed_nonce_is_deterministic() {
        let a = seal_with_nonce(&key(3), 1, &[4; 24], b"v", b"c").unwrap();
        let b = seal_with_nonce(&key(3), 1, &[4; 24], b"v", b"c").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 4 + 1 + 4 + 1 + 24 + 1 + 16);
    }
}
