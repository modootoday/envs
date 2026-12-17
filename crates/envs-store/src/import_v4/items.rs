//! Steps 2 and 3 of section 12: unlock the version 4 data key, then open every item. A bad
//! item is skipped and reported; the import goes on.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};

use envs_core::rules::valid_secret_name;
use envs_crypto::kdf::V4_SCRYPT;
use envs_crypto::v4::{self, Unlock, Wrap};
use envs_crypto::{CryptoError, Key32, hex};
use zeroize::Zeroizing;

use super::source::{ItemRow, ReleaseRow, SourceRow, WrapRow};
use super::{ImportError, SkipReason, Skipped};

/// The 0.x unlock rule caps how many unretired wraps of one method are tried.
const MAX_WRAPS_TRIED: usize = 16;

/// The data key, from the first unretired wrap of the matching method that opens.
pub(crate) fn unlock(rows: &[WrapRow], unlock: &Unlock<'_>) -> Result<Key32, ImportError> {
    let wraps: Vec<Wrap<'_>> = rows
        .iter()
        .map(|w| Wrap {
            wrap_id: &w.wrap_id,
            method: &w.method,
            salt: &w.salt,
            n: w.n,
            r: w.r,
            p: w.p,
            envelope: &w.envelope,
            retired: w.retired,
        })
        .collect();
    if let Unlock::Recovery(_) = unlock {
        let mut tried = wraps
            .iter()
            .filter(|w| w.method == "recovery" && !w.retired)
            .take(MAX_WRAPS_TRIED)
            .peekable();
        let any = tried.peek().is_some();
        if any && !tried.any(|w| (w.n, w.r, w.p) == V4_SCRYPT) {
            return Err(ImportError::ScryptParams);
        }
    }
    v4::unlock_dek(&wraps, unlock).map_err(|e| match e {
        CryptoError::Auth => ImportError::Unlock,
        other => ImportError::Crypto(other),
    })
}

/// Opened items: `(source index, name)` to `(release index, value)`.
pub(crate) type Opened = BTreeMap<(usize, String), BTreeMap<usize, Zeroizing<Vec<u8>>>>;

/// Opens one item and checks it, without telling a caller more than the skip reason.
fn open_one(
    dek: &Key32,
    source_id: &str,
    key_hash: &[u8; 32],
    revision_id: &str,
    envelope: &[u8],
) -> Result<(String, Zeroizing<Vec<u8>>), SkipReason> {
    let context = v4::item_context(source_id, key_hash, revision_id);
    let plain = v4::open(dek, envelope, &context).map_err(|_| SkipReason::DoesNotOpen)?;
    let split = plain
        .iter()
        .position(|&b| b == b'=')
        .ok_or(SkipReason::NoEquals)?;
    let name = std::str::from_utf8(&plain[..split]).map_err(|_| SkipReason::InvalidName)?;
    if !v4::name_mac_matches(dek, name, key_hash) {
        return Err(SkipReason::KeyHashMismatch);
    }
    if !valid_secret_name(name) {
        return Err(SkipReason::InvalidName);
    }
    Ok((name.to_owned(), Zeroizing::new(plain[split + 1..].to_vec())))
}

/// Opens every item; the skipped ones are returned with their reason, never a value.
pub(crate) fn open_all(
    dek: &Key32,
    sources: &[SourceRow],
    releases: &[ReleaseRow],
    rows: Vec<ItemRow>,
) -> (Opened, Vec<Skipped>) {
    let source_of: HashMap<&str, usize> = sources
        .iter()
        .enumerate()
        .map(|(i, s)| (s.source_id.as_str(), i))
        .collect();
    let release_of: HashMap<&str, usize> = releases
        .iter()
        .enumerate()
        .map(|(i, r)| (r.revision_id.as_str(), i))
        .collect();
    let mut opened = Opened::new();
    let mut skipped = Vec::new();
    for row in rows {
        let source = row
            .source_id
            .as_deref()
            .and_then(|id| source_of.get(id).copied());
        let release = row
            .revision_id
            .as_deref()
            .and_then(|id| release_of.get(id).copied());
        let mut skip = Skipped {
            source: source.map(|i| sources[i].alias.clone()),
            revision_id: row.revision_id.clone(),
            key_hash: row.key_hash.as_deref().map(hex::lower),
            reason: SkipReason::Malformed,
        };
        let key_hash: Option<[u8; 32]> = row.key_hash.as_deref().and_then(|h| h.try_into().ok());
        let (Some(si), Some(ri), Some(key_hash), Some(envelope)) =
            (source, release, key_hash, row.envelope.as_deref())
        else {
            if row.source_id.is_some() && source.is_none() {
                skip.reason = SkipReason::UnknownSource;
            } else if row.revision_id.is_some() && release.is_none() {
                skip.reason = SkipReason::UnknownRelease;
            }
            skipped.push(skip);
            continue;
        };
        match open_one(
            dek,
            &sources[si].source_id,
            &key_hash,
            &releases[ri].revision_id,
            envelope,
        ) {
            Ok((name, value)) => {
                if let Entry::Vacant(slot) = opened.entry((si, name)).or_default().entry(ri) {
                    slot.insert(value);
                } else {
                    skip.reason = SkipReason::Duplicate;
                    skipped.push(skip);
                }
            }
            Err(reason) => {
                skip.reason = reason;
                skipped.push(skip);
            }
        }
    }
    (opened, skipped)
}
