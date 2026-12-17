//! Reading one value (section 7.5), in the order the section requires. The caller has
//! already replayed and verified the log (step 1).

use envs_core::op::State;
use envs_core::rules::valid_time;
use envs_crypto::envelope;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::{self, SetEpoch, Use};

use crate::error::ReadError;
use crate::file::Catalog;
use crate::keys::Keys;
use crate::payload::{self, Payload};
use crate::replay::CatalogState;
use crate::replay::state::{SecretRec, SetRec};

/// Which version to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector {
    /// The version the `current` alias names.
    Current,
    /// A version named by number; disabled and expired versions are then allowed.
    Number(u64),
}

/// A value that was read, with the version it came from.
#[derive(Debug)]
pub struct Secret {
    pub number: u64,
    pub payload: Payload,
}

/// Step 2: the live secret of the set whose `name_mac` matches under the current epoch.
///
/// # Errors
/// `NoSuchSet`, `NoSuchSecret` or a key failure.
pub fn find<'s>(
    state: &'s CatalogState,
    keys: &Keys<'_>,
    set_name: &str,
    name: &str,
) -> Result<(&'s SetRec, &'s SecretRec), ReadError> {
    let set = state.set_by_name(set_name).ok_or(ReadError::NoSuchSet)?;
    let dek = keys.dek(&set.id, set.epoch())?;
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id: &set.id,
        epoch: set.epoch(),
    };
    let mac = v5::name_mac(&dek, at, name);
    let secret = state
        .live_secret(&set.id, &mac)
        .ok_or(ReadError::NoSuchSecret)?;
    Ok((set, secret))
}

/// The alias map of a secret, opened with the key of the epoch in its header.
///
/// # Errors
/// A read failure for an envelope, padding or content problem.
pub fn aliases(
    state: &CatalogState,
    keys: &Keys<'_>,
    secret: &SecretRec,
) -> Result<std::collections::BTreeMap<String, u64>, ReadError> {
    let Some(rec) = &secret.aliases else {
        return Ok(std::collections::BTreeMap::new());
    };
    let dek = keys.dek(&secret.set_id, rec.epoch)?;
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id: &secret.set_id,
        epoch: rec.epoch,
    };
    let key = v5::use_key(&dek, at, Use::Aliases);
    let context = v5::aliases_context(at, &secret.id, rec.seq);
    let (key_epoch, plain) =
        envelope::open(&key, &rec.sealed, &context).map_err(|_| ReadError::Envelope)?;
    if key_epoch != rec.epoch {
        return Err(ReadError::KeyEpoch);
    }
    let unpadded = v5::unpad(&plain).map_err(|_| ReadError::Padding)?;
    payload::decode_aliases(unpadded)
}

/// Steps 5 to 7 for one version, with no state or expiry rule: the writer uses this to
/// learn a secret's name before a rename.
///
/// # Errors
/// A read failure for the blob, the envelope, the padding or the content.
pub fn open_version(
    state: &CatalogState,
    catalog: &Catalog,
    keys: &Keys<'_>,
    secret: &SecretRec,
    number: u64,
) -> Result<Payload, ReadError> {
    let version = secret.version(number).ok_or(ReadError::NoSuchVersion)?;
    let blob = catalog
        .blob(&version.payload_hash)
        .map_err(|_| ReadError::Storage)?;
    open_blob(state, keys, secret, number, blob)
}

/// Steps 5 to 7 for one version whose blob the caller already fetched, so that a storage
/// failure stays apart from the content failures this returns.
///
/// # Errors
/// A read failure for a missing blob, the envelope, the padding or the content.
pub(crate) fn open_blob(
    state: &CatalogState,
    keys: &Keys<'_>,
    secret: &SecretRec,
    number: u64,
    blob: Option<Vec<u8>>,
) -> Result<Payload, ReadError> {
    let version = secret.version(number).ok_or(ReadError::NoSuchVersion)?;
    let blob = blob.ok_or(ReadError::BlobMissing)?;
    let len = u64::try_from(blob.len()).unwrap_or(u64::MAX);
    if len != version.payload_len || sha256(&blob) != version.payload_hash {
        return Err(ReadError::BlobMismatch);
    }
    let dek = keys.dek(&secret.set_id, version.epoch)?;
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id: &secret.set_id,
        epoch: version.epoch,
    };
    let key = v5::use_key(&dek, at, Use::Version);
    let context = v5::version_context(at, &secret.id, number);
    let (key_epoch, plain) =
        envelope::open(&key, &blob, &context).map_err(|_| ReadError::Envelope)?;
    if key_epoch != version.epoch {
        return Err(ReadError::KeyEpoch);
    }
    let unpadded = v5::unpad(&plain).map_err(|_| ReadError::Padding)?;
    payload::decode(unpadded)
}

/// Section 7.5 steps 2 to 7. `now` is the reader's clock as a section 2 time.
///
/// # Errors
/// A typed read failure; none of them changes whether the log is valid.
pub fn read(
    state: &CatalogState,
    catalog: &Catalog,
    keys: &Keys<'_>,
    set_name: &str,
    name: &str,
    selector: Selector,
    now: &str,
) -> Result<Secret, ReadError> {
    if !valid_time(now) {
        return Err(ReadError::Clock);
    }
    let (_, secret) = find(state, keys, set_name, name)?;
    let number = match selector {
        Selector::Number(n) => n,
        Selector::Current => *aliases(state, keys, secret)?
            .get("current")
            .ok_or(ReadError::NoDefault)?,
    };
    let version = secret.version(number).ok_or(ReadError::NoSuchVersion)?;
    let passed = |at: &Option<String>| at.as_deref().is_some_and(|t| t <= now);
    match version.state {
        State::Destroyed => return Err(ReadError::Destroyed),
        State::DestroyScheduled if passed(&version.destroy_at) => {
            return Err(ReadError::Destroyed);
        }
        State::Disabled if selector == Selector::Current => return Err(ReadError::Disabled),
        _ => {}
    }
    if selector == Selector::Current && passed(&version.expires_at) {
        return Err(ReadError::Expired);
    }
    let payload = open_version(state, catalog, keys, secret, number)?;
    if payload.name != name {
        return Err(ReadError::NameMismatch);
    }
    Ok(Secret { number, payload })
}
