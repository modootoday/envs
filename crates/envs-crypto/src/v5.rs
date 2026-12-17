//! Version 5 key schedule, entry signing input and payload padding (catalog-v5 sections 5 and 7).

use zeroize::Zeroizing;

use crate::ctx::ctx;
use crate::kdf::{hkdf32, hmac_sha256, sha256};
use crate::{CryptoError, Key32};

/// The uses a set DEK is split into; the DEK itself is never used directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    Version,
    Aliases,
    Prev,
    Name,
    Commit,
}

impl Use {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Version => b"version",
            Self::Aliases => b"aliases",
            Self::Prev => b"prev",
            Self::Name => b"name",
            Self::Commit => b"commit",
        }
    }
}

/// A set and epoch inside one catalog: the inputs every set-key context repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetEpoch<'a> {
    pub catalog_id: &'a [u8; 16],
    pub set_id: &'a [u8; 16],
    pub epoch: u32,
}

/// `HKDF(DEK(s, e), ctx("dek-use", catalog_id, set_id, u32(e), use))`.
#[must_use]
pub fn use_key(dek: &Key32, at: SetEpoch<'_>, purpose: Use) -> Key32 {
    hkdf32(
        dek.expose(),
        &ctx(
            "dek-use",
            &[
                at.catalog_id,
                at.set_id,
                &at.epoch.to_be_bytes(),
                purpose.label(),
            ],
        ),
    )
}

/// `MAC(use_key(s, e, "commit"), ctx("dek-commit", catalog_id, set_id, u32(e)))`.
#[must_use]
pub fn dek_commit(dek: &Key32, at: SetEpoch<'_>) -> [u8; 32] {
    let key = use_key(dek, at, Use::Commit);
    hmac_sha256(
        key.expose(),
        &ctx(
            "dek-commit",
            &[at.catalog_id, at.set_id, &at.epoch.to_be_bytes()],
        ),
    )
}

/// `MAC(use_key(s, e, "name"), ctx("name", name))`.
#[must_use]
pub fn name_mac(dek: &Key32, at: SetEpoch<'_>, name: &str) -> [u8; 32] {
    let key = use_key(dek, at, Use::Name);
    hmac_sha256(key.expose(), &ctx("name", &[name.as_bytes()]))
}

/// Context of `dek_under_root`: `ctx("set-dek", catalog_id, set_id, u32(e), u32(r))`.
#[must_use]
pub fn set_dek_context(at: SetEpoch<'_>, root_epoch: u32) -> Vec<u8> {
    ctx(
        "set-dek",
        &[
            at.catalog_id,
            at.set_id,
            &at.epoch.to_be_bytes(),
            &root_epoch.to_be_bytes(),
        ],
    )
}

/// Context of `prev_under_new` for the DEK of epoch `at.epoch`, sealed under epoch + 1.
#[must_use]
pub fn set_dek_prev_context(at: SetEpoch<'_>) -> Vec<u8> {
    ctx(
        "set-dek-prev",
        &[at.catalog_id, at.set_id, &at.epoch.to_be_bytes()],
    )
}

/// Context of a payload envelope.
#[must_use]
pub fn version_context(at: SetEpoch<'_>, secret_id: &[u8; 16], number: u64) -> Vec<u8> {
    ctx(
        "version",
        &[
            at.catalog_id,
            at.set_id,
            secret_id,
            &number.to_be_bytes(),
            &at.epoch.to_be_bytes(),
        ],
    )
}

/// Context of `sealed_aliases`; `seq` is the sequence of the entry that carries it.
#[must_use]
pub fn aliases_context(at: SetEpoch<'_>, secret_id: &[u8; 16], seq: u64) -> Vec<u8> {
    ctx(
        "aliases",
        &[
            at.catalog_id,
            at.set_id,
            secret_id,
            &at.epoch.to_be_bytes(),
            &seq.to_be_bytes(),
        ],
    )
}

/// HPKE `info` of a recipient wrap: `ctx("wrap-recipient", catalog_id, target, wrap_id, fp)`.
#[must_use]
pub fn wrap_recipient_info(
    catalog_id: &[u8; 16],
    target: &[u8; 20],
    wrap_id: &[u8; 16],
    fingerprint: &str,
) -> Vec<u8> {
    ctx(
        "wrap-recipient",
        &[catalog_id, target, wrap_id, fingerprint.as_bytes()],
    )
}

/// The bytes an entry signature covers: `ctx("entry", cbor(entry))`.
#[must_use]
pub fn entry_message(entry_cbor: &[u8]) -> Vec<u8> {
    ctx("entry", &[entry_cbor])
}

/// `H(ctx("entry-hash", cbor(entry), sig))`.
#[must_use]
pub fn entry_hash(entry_cbor: &[u8], sig: &[u8; 64]) -> [u8; 32] {
    sha256(&ctx("entry-hash", &[entry_cbor, sig]))
}

const BLOCK: usize = 256;

/// `u32(len(c)) || c || zeros`, to the smallest multiple of 256 that fits.
///
/// # Errors
/// When `c` is longer than a u32 can count.
pub fn pad(content: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let len = u32::try_from(content.len()).map_err(|_| CryptoError::Input("payload too long"))?;
    let total = (4 + content.len()).div_ceil(BLOCK) * BLOCK;
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(content);
    out.resize(total, 0);
    Ok(out)
}

/// Checks the length prefix, that the total is the smallest multiple of 256, and that the
/// padding is zero; returns `c`.
///
/// # Errors
/// `Format` for any deviation; the caller reports it as a read failure.
pub fn unpad(padded: &[u8]) -> Result<&[u8], CryptoError> {
    let head: [u8; 4] = padded
        .get(..4)
        .and_then(|h| h.try_into().ok())
        .ok_or(CryptoError::Format("padded payload too short"))?;
    let len = usize::try_from(u32::from_be_bytes(head))
        .map_err(|_| CryptoError::Format("payload length"))?;
    let end = 4usize
        .checked_add(len)
        .filter(|end| *end <= padded.len())
        .ok_or(CryptoError::Format("payload length does not fit"))?;
    if padded.len() != end.div_ceil(BLOCK) * BLOCK || padded.len() % BLOCK != 0 {
        return Err(CryptoError::Format(
            "padding is not the smallest multiple of 256",
        ));
    }
    if padded[end..].iter().any(|&b| b != 0) {
        return Err(CryptoError::Format("padding bytes are not zero"));
    }
    Ok(&padded[4..end])
}

#[cfg(test)]
mod tests {
    use super::{SetEpoch, Use, dek_commit, entry_hash, name_mac, pad, unpad, use_key};
    use crate::Key32;

    const CAT: [u8; 16] = [1; 16];
    const SET: [u8; 16] = [2; 16];

    fn at(epoch: u32) -> SetEpoch<'static> {
        SetEpoch {
            catalog_id: &CAT,
            set_id: &SET,
            epoch,
        }
    }

    #[test]
    fn uses_epochs_and_sets_give_distinct_keys() {
        let dek = Key32::from_bytes([3; 32]);
        let a = use_key(&dek, at(1), Use::Version);
        assert_ne!(a.expose(), use_key(&dek, at(1), Use::Aliases).expose());
        assert_ne!(a.expose(), use_key(&dek, at(2), Use::Version).expose());
        let other = [9u8; 16];
        let elsewhere = SetEpoch {
            catalog_id: &CAT,
            set_id: &other,
            epoch: 1,
        };
        assert_ne!(a.expose(), use_key(&dek, elsewhere, Use::Version).expose());
        assert_ne!(dek_commit(&dek, at(1)), dek_commit(&dek, at(2)));
        assert_ne!(name_mac(&dek, at(1), "A"), name_mac(&dek, at(2), "A"));
        assert_eq!(name_mac(&dek, at(1), "A"), name_mac(&dek, at(1), "A"));
    }

    #[test]
    fn entry_hash_binds_the_signature() {
        assert_ne!(entry_hash(b"e", &[0; 64]), entry_hash(b"e", &[1; 64]));
    }

    #[test]
    fn padding_round_trips_and_is_strict() {
        for len in [0usize, 1, 251, 252, 253, 600] {
            let content = vec![7u8; len];
            let padded = pad(&content).unwrap();
            assert_eq!(padded.len() % 256, 0);
            assert!(padded.len() >= 4 + len && padded.len() < 4 + len + 256);
            assert_eq!(unpad(&padded).unwrap(), content.as_slice());
        }
        let mut dirty = pad(b"x").unwrap();
        dirty[10] = 1;
        assert!(unpad(&dirty).is_err());
        let mut too_long = pad(b"x").unwrap().to_vec();
        too_long.extend_from_slice(&[0; 256]);
        assert!(unpad(&too_long).is_err());
        let mut lying = pad(b"x").unwrap();
        lying[3] = 255;
        assert!(unpad(&lying).is_err());
        assert!(unpad(&[0, 0]).is_err());
    }
}
