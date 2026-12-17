//! What a rotation needs before its `set.rotate` operations: the name of every live secret,
//! and for a live secret with no readable version, the `version.state` destroys of section 7.3.

use std::collections::BTreeMap;

use envs_core::op::{Hash, Op, State, Uuid};
use envs_crypto::Key32;
use envs_crypto::v5::{self, SetEpoch};

use crate::error::{ReadError, StoreError};
use crate::file::Catalog;
use crate::keys::{Keys, Unlock};
use crate::read::open_blob;
use crate::replay::CatalogState;
use crate::replay::state::SecretRec;
use crate::session::Session;

/// What a rotating writer did besides the rotation itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationReport {
    /// Live secrets with no readable version, destroyed first (section 7.3), as
    /// `(set_id, secret_id)`.
    pub destroyed: Vec<(Uuid, Uuid)>,
    /// Recovery and passphrase root wraps a root rotation left out (section 1).
    pub dropped_password_wraps: usize,
}

/// How a rotating writer treats a live secret with no readable version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RotateOptions {
    /// Destroy such secrets before the rotation (section 7.3). Off by default: the rotation
    /// then refuses with `StoreError::Unreadable` and appends nothing, because a deleted or
    /// damaged blob may still be restored from a backup.
    pub destroy_unreadable: bool,
}

/// The names of the live secrets of each set to rotate, and the live secrets to destroy.
#[derive(Debug, Default)]
pub(super) struct Plan {
    names: BTreeMap<Uuid, Vec<(Uuid, String)>>,
    pub doomed: Vec<(Uuid, Uuid)>,
}

impl Plan {
    pub fn names(&self, set_id: &Uuid) -> &[(Uuid, String)] {
        self.names.get(set_id).map_or(&[], Vec::as_slice)
    }

    /// Refuses a rotation that would destroy secrets the caller did not allow it to.
    pub fn allow(&self, options: RotateOptions) -> Result<(), StoreError> {
        if self.doomed.is_empty() || options.destroy_unreadable {
            Ok(())
        } else {
            Err(StoreError::Unreadable {
                secrets: self.doomed.clone(),
            })
        }
    }
}

/// Only a failure of the version's own stored content makes it unreadable. Anything about
/// the store or the caller aborts the rotation instead. Every variant is listed on purpose.
fn content_failure(e: ReadError) -> Result<(), StoreError> {
    match e {
        ReadError::BlobMissing
        | ReadError::BlobMismatch
        | ReadError::Envelope
        | ReadError::Padding
        | ReadError::Content(_)
        | ReadError::KeyEpoch
        | ReadError::DekCommit
        | ReadError::NameMismatch => Ok(()),
        ReadError::Storage
        | ReadError::NoAccess
        | ReadError::NoSuchSet
        | ReadError::NoSuchSecret
        | ReadError::NoDefault
        | ReadError::NoSuchVersion
        | ReadError::Destroyed
        | ReadError::Disabled
        | ReadError::Expired
        | ReadError::Clock => Err(StoreError::Read(e)),
    }
}

/// The newest version whose decrypted name reproduces the secret's current `name_mac`. A
/// payload name alone is not trusted: any writer of the set can seal one.
fn name_of(
    state: &CatalogState,
    catalog: &Catalog,
    keys: &Keys<'_>,
    secret: &SecretRec,
    (dek, at): (&Key32, SetEpoch<'_>),
) -> Result<Option<String>, StoreError> {
    let live = secret
        .versions
        .iter()
        .rev()
        .filter(|v| v.state != State::Destroyed);
    for v in live {
        let blob = catalog.blob(&v.payload_hash)?;
        match open_blob(state, keys, secret, v.number, blob) {
            Ok(payload) if v5::name_mac(dek, at, &payload.name) == secret.name_mac => {
                return Ok(Some(payload.name));
            }
            Ok(_) => {}
            Err(e) => content_failure(e)?,
        }
    }
    Ok(None)
}

/// Reads the name of every live secret of `sets` under the current epoch.
///
/// # Errors
/// When the signer cannot reach a set's current DEK, or the store cannot be read.
pub(super) fn plan(
    state: &CatalogState,
    catalog: &Catalog,
    keys: &Keys<'_>,
    sets: &[Uuid],
) -> Result<Plan, StoreError> {
    let mut plan = Plan::default();
    for set_id in sets {
        let set = state
            .sets
            .get(set_id)
            .ok_or(StoreError::Input("no such set"))?;
        let dek = keys.dek(set_id, set.epoch())?;
        let at = SetEpoch {
            catalog_id: &state.catalog_id,
            set_id,
            epoch: set.epoch(),
        };
        let mut names = Vec::new();
        for secret in state.secrets.values() {
            if secret.set_id != *set_id || !secret.is_live() {
                continue;
            }
            match name_of(state, catalog, keys, secret, (&dek, at))? {
                Some(name) => names.push((secret.id, name)),
                None => plan.doomed.push((*set_id, secret.id)),
            }
        }
        plan.names.insert(*set_id, names);
    }
    Ok(plan)
}

/// `version.state` destroyed for every version of `secrets` not yet destroyed, and the blobs
/// to delete in the same transaction.
pub(super) fn destroy_ops(state: &CatalogState, secrets: &[(Uuid, Uuid)]) -> (Vec<Op>, Vec<Hash>) {
    let mut ops = Vec::new();
    let mut blobs = Vec::new();
    for secret in secrets.iter().filter_map(|(_, id)| state.secrets.get(id)) {
        for v in secret
            .versions
            .iter()
            .filter(|v| v.state != State::Destroyed)
        {
            ops.push(Op::VersionState {
                set_id: secret.set_id,
                secret_id: secret.id,
                number: v.number,
                state: State::Destroyed,
                destroy_at: None,
            });
            blobs.push(v.payload_hash);
        }
    }
    (ops, blobs)
}

/// The error of a call that appended entries before `cause` stopped it; with nothing to
/// report, `cause` alone.
pub(super) fn partial(report: RotationReport, cause: StoreError) -> StoreError {
    if report == RotationReport::default() {
        cause
    } else {
        StoreError::PartiallyApplied {
            report,
            cause: Box::new(cause),
        }
    }
}

/// The result of a rotating call after its one append. An entry that landed while the trust
/// record did not move still carries its report.
pub(super) fn finish(
    appended: Result<u64, StoreError>,
    report: RotationReport,
) -> Result<RotationReport, StoreError> {
    match appended {
        Ok(_) => Ok(report),
        Err(cause @ StoreError::CommittedTrustNotAdvanced { .. }) => Err(partial(report, cause)),
        Err(cause) => Err(cause),
    }
}

impl Session {
    /// The live secrets of `sets` with no readable version, as `(set_id, secret_id)`: what a
    /// rotation of those sets refuses over, or destroys when allowed to. Appends nothing.
    ///
    /// # Errors
    /// When the unlock method cannot reach a set's current DEK, or the store cannot be read.
    pub fn rotation_plan(
        &self,
        unlock: Unlock<'_>,
        sets: &[Uuid],
    ) -> Result<Vec<(Uuid, Uuid)>, StoreError> {
        let keys = self.keys(unlock)?;
        Ok(plan(&self.state, &self.catalog, &keys, sets)?.doomed)
    }
}
