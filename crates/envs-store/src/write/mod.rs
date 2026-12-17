//! Writers for every operation (sections 6, 7 and 11). Each checks its own authority,
//! seals with the current epochs and fresh nonces, and appends through `Session::commit`,
//! which replays the new entry before it is stored.

mod identity;
mod root;
mod rotation;
mod sets;
mod versions;

pub use rotation::{RotateOptions, RotationReport};
pub use versions::PutOptions;

use std::path::Path;

use envs_core::op::{Entry, Op, RecipientWrap, Target, Uuid, Wrap, encode_entry};
use envs_crypto::identity::Identity;
use envs_crypto::v5::{self, SetEpoch, entry_message};
use envs_crypto::{Key32, envelope, hpke_wrap};

use crate::error::StoreError;
use crate::file::{Append, Catalog, Expect, LogRow};
use crate::ids;
use crate::platform::{self, FileId};
use crate::replay::{self, CatalogState, root_target};
use crate::session::Session;
use crate::trust::TrustStore;

/// A recipient wrap of `key` for `holder`, with a fresh wrap id.
pub(crate) fn recipient(
    catalog_id: &Uuid,
    target: &Target,
    holder: &str,
    holder_x25519: &[u8; 32],
    key: &Key32,
) -> Result<RecipientWrap, StoreError> {
    let wrap_id = ids::uuid_v7()?;
    let info = v5::wrap_recipient_info(catalog_id, target, &wrap_id, holder);
    let wrapped: [u8; 80] = hpke_wrap::seal(holder_x25519, &info, key)?
        .try_into()
        .map_err(|_| StoreError::Input("a recipient wrap is not 80 bytes"))?;
    Ok(RecipientWrap {
        wrap_id,
        target: *target,
        holder: holder.to_owned(),
        wrapped,
    })
}

/// A new set DEK at `at`: its `dek_under_root` under `(rk, root_epoch)` and its commitment.
pub(crate) fn new_dek(
    at: SetEpoch<'_>,
    rk: &Key32,
    root_epoch: u32,
) -> Result<(Key32, Vec<u8>, [u8; 32]), StoreError> {
    let dek = Key32::random()?;
    let under_root = envelope::seal(
        rk,
        root_epoch,
        dek.expose(),
        &v5::set_dek_context(at, root_epoch),
    )?;
    let commit = v5::dek_commit(&dek, at);
    Ok((dek, under_root, commit))
}

impl Session {
    /// Creates a catalog with its genesis entry, signed by `owner`, and its trust record.
    ///
    /// # Errors
    /// When the path exists, or on any storage or crypto failure.
    pub fn create(
        path: &Path,
        owner: &Identity,
        label: &str,
        trust: TrustStore,
    ) -> Result<Self, StoreError> {
        Self::create_identified(path, owner, label, trust).map(|(session, _)| session)
    }

    /// As create, with the id of the file made. Any failure after the file exists removes it,
    /// unless the path names another file by then, and undoes its trust record changes.
    pub(crate) fn create_identified(
        path: &Path,
        owner: &Identity,
        label: &str,
        trust: TrustStore,
    ) -> Result<(Self, FileId), StoreError> {
        let catalog_id = ids::uuid_v7()?;
        let fp = owner.fingerprint();
        let rk = Key32::random()?;
        let wrap = recipient(
            &catalog_id,
            &root_target(1),
            &fp,
            &owner.x25519_public(),
            &rk,
        )?;
        let entry = Entry {
            catalog_id,
            seq: 1,
            prev: [0; 32],
            time: ids::now(),
            signer: fp,
            ops: vec![Op::Genesis {
                x25519: owner.x25519_public(),
                ed25519: owner.ed25519_public(),
                label: label.to_owned(),
                root_wraps: vec![Wrap::Recipient(wrap)],
            }],
        };
        let bytes = encode_entry(&entry);
        let sig = owner.sign(&entry_message(&bytes));
        let row = LogRow {
            seq: 1,
            entry: bytes,
            sig,
        };
        let state: CatalogState =
            replay::replay(&catalog_id, std::slice::from_ref(&row)).map_err(StoreError::Replay)?;
        let before = trust.all()?;
        let undo = trust.clone();
        let genesis_hash = state.genesis_hash;
        let (mut catalog, id) = Catalog::create_identified(path, &catalog_id)?;
        // The catalog is dropped by then: an open file cannot be removed everywhere.
        let made = catalog
            .append(&row, &Append::default(), &Expect::default())
            .and_then(|()| Self::created(catalog, state, trust));
        match made {
            Ok(session) => Ok((session, id)),
            Err(e) => {
                let removed = platform::remove_if_same(path, id).map_err(StoreError::Io);
                let undone = undo.undo_create(&before, &genesis_hash);
                Err(e.after_cleanup(removed.and(undone)))
            }
        }
    }
}
