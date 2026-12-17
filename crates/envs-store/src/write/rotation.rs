//! What a rotation needs before its `set.rotate` operations: the name of every live secret,
//! and for a live secret with no readable version, the `version.state` destroys of section 7.3.

use std::collections::BTreeMap;

use envs_core::op::{Hash, Op, State, Uuid};
use envs_crypto::Key32;
use envs_crypto::v5::{self, SetEpoch};

use crate::error::StoreError;
use crate::file::Catalog;
use crate::keys::Keys;
use crate::read::open_version;
use crate::replay::CatalogState;
use crate::replay::state::SecretRec;

/// What a rotating writer did besides the rotation itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationReport {
    /// Live secrets with no readable version, destroyed first (section 7.3), by `secret_id`.
    pub destroyed: Vec<Uuid>,
    /// Recovery and passphrase root wraps a root rotation left out (section 1).
    pub dropped_password_wraps: usize,
}

/// The names of the live secrets of each set to rotate, and the live secrets to destroy.
#[derive(Debug, Default)]
pub(super) struct Plan {
    names: BTreeMap<Uuid, Vec<(Uuid, String)>>,
    pub doomed: Vec<Uuid>,
}

impl Plan {
    pub fn names(&self, set_id: &Uuid) -> &[(Uuid, String)] {
        self.names.get(set_id).map_or(&[], Vec::as_slice)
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
) -> Option<String> {
    secret
        .versions
        .iter()
        .rev()
        .filter(|v| v.state != State::Destroyed)
        .find_map(|v| {
            let payload = open_version(state, catalog, keys, secret, v.number).ok()?;
            (v5::name_mac(dek, at, &payload.name) == secret.name_mac).then(|| payload.name.clone())
        })
}

/// Reads the name of every live secret of `sets` under the current epoch.
///
/// # Errors
/// When the signer cannot reach a set's current DEK.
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
            match name_of(state, catalog, keys, secret, (&dek, at)) {
                Some(name) => names.push((secret.id, name)),
                None => plan.doomed.push(secret.id),
            }
        }
        plan.names.insert(*set_id, names);
    }
    Ok(plan)
}

/// `version.state` destroyed for every version of `secrets` not yet destroyed, and the blobs
/// to delete in the same transaction.
pub(super) fn destroy_ops(state: &CatalogState, secrets: &[Uuid]) -> (Vec<Op>, Vec<Hash>) {
    let mut ops = Vec::new();
    let mut blobs = Vec::new();
    for secret in secrets.iter().filter_map(|id| state.secrets.get(id)) {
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
