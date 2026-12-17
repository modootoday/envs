//! Writers of `set.create`, `set.grant` and `set.rotate`, and the rotation builder the
//! revoke and root rotation runs share.

use envs_core::op::{Op, Uuid, Wrap};
use envs_core::rules::valid_set_name;
use envs_crypto::identity::Identity;
use envs_crypto::v5::{self, SetEpoch, Use};
use envs_crypto::{Key32, envelope};

use super::rotation::{self, RotateOptions, RotationReport, destroy_ops, finish};
use super::{new_dek, recipient};
use crate::error::StoreError;
use crate::file::Append;
use crate::ids;
use crate::keys::{Keys, Unlock};
use crate::replay::{CatalogState, set_target};
use crate::session::{Need, Session};

/// A `set.rotate` for `set_id` under the root key `root` at `root_epoch`, keeping every
/// current recipient wrap except `drop` and removed identities. `names` are the live
/// secrets that stay live, with their names.
pub(super) fn rotate_op(
    state: &CatalogState,
    keys: &Keys<'_>,
    set_id: &Uuid,
    root: (&Key32, u32),
    drop: &[&str],
    names: &[(Uuid, String)],
) -> Result<Op, StoreError> {
    let set = state
        .sets
        .get(set_id)
        .ok_or(StoreError::Input("no such set"))?;
    let old_epoch = set.epoch();
    let epoch = old_epoch
        .checked_add(1)
        .ok_or(StoreError::Input("the set epoch is exhausted"))?;
    let old_dek = keys.dek(set_id, old_epoch)?;
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id,
        epoch,
    };
    let older = SetEpoch {
        epoch: old_epoch,
        ..at
    };
    let (dek, dek_under_root, dek_commit) = new_dek(at, root.0, root.1)?;
    let prev_key = v5::use_key(&dek, at, Use::Prev);
    let prev_under_new = envelope::seal(
        &prev_key,
        epoch,
        old_dek.expose(),
        &v5::set_dek_prev_context(older),
    )?;
    let target = set_target(set_id, epoch);
    let mut wraps = Vec::new();
    for w in &set.current().wraps {
        if drop.contains(&w.holder.as_str()) {
            continue;
        }
        let Some(holder) = state.identities.get(&w.holder).filter(|i| i.role.is_some()) else {
            continue;
        };
        wraps.push(Wrap::Recipient(recipient(
            &state.catalog_id,
            &target,
            &w.holder,
            &holder.x25519,
            &dek,
        )?));
    }
    let renames = names
        .iter()
        .map(|(id, name)| (*id, v5::name_mac(&dek, at, name)))
        .collect();
    Ok(Op::SetRotate {
        set_id: *set_id,
        epoch: u64::from(epoch),
        dek_under_root,
        dek_commit,
        prev_under_new,
        wraps,
        renames,
    })
}

impl Session {
    pub(super) fn set_id(&self, name: &str) -> Result<Uuid, StoreError> {
        self.state
            .set_by_name(name)
            .map(|s| s.id)
            .ok_or(StoreError::Input("no such set"))
    }

    /// Creates a set and wraps its DEK for the named identities. Returns the set id.
    ///
    /// # Errors
    /// `Authority` for a non-owner, `Input` for a bad name or holder.
    pub fn set_create(
        &mut self,
        signer: &Identity,
        name: &str,
        holders: &[&str],
    ) -> Result<Uuid, StoreError> {
        self.require(signer, Need::Owner)?;
        if !valid_set_name(name) || self.state.set_by_name(name).is_some() {
            return Err(StoreError::Input("the set name is invalid or taken"));
        }
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let rk = keys
            .root()
            .ok_or(StoreError::Authority("the signer has no root wrap"))?;
        let set_id = ids::uuid_v7()?;
        let at = SetEpoch {
            catalog_id: &self.state.catalog_id,
            set_id: &set_id,
            epoch: 1,
        };
        let (dek, dek_under_root, dek_commit) = new_dek(at, rk, self.state.root.epoch)?;
        let target = set_target(&set_id, 1);
        let mut wraps = Vec::new();
        for fp in holders {
            let id = self
                .state
                .identities
                .get(*fp)
                .ok_or(StoreError::Input("unknown holder"))?;
            wraps.push(Wrap::Recipient(recipient(
                &self.state.catalog_id,
                &target,
                fp,
                &id.x25519,
                &dek,
            )?));
        }
        drop(keys);
        let op = Op::SetCreate {
            set_id,
            name: name.to_owned(),
            dek_under_root,
            dek_commit,
            wraps,
        };
        self.commit(signer, vec![op], &Append::default())?;
        Ok(set_id)
    }

    /// Wraps the set's current DEK for one more identity.
    ///
    /// # Errors
    /// `Authority` for a non-owner, `Input` for an unknown set or holder.
    pub fn set_grant(
        &mut self,
        signer: &Identity,
        set: &str,
        holder: &str,
    ) -> Result<(), StoreError> {
        self.require(signer, Need::Owner)?;
        let set_id = self.set_id(set)?;
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let epoch = self.state.sets[&set_id].epoch();
        let dek = keys.dek(&set_id, epoch)?;
        let id = self
            .state
            .identities
            .get(holder)
            .ok_or(StoreError::Input("unknown holder"))?;
        let wrap = recipient(
            &self.state.catalog_id,
            &set_target(&set_id, epoch),
            holder,
            &id.x25519,
            &dek,
        )?;
        drop(keys);
        self.commit(
            signer,
            vec![Op::SetGrant { set_id, wrap }],
            &Append::default(),
        )?;
        Ok(())
    }

    /// Rotates a set's DEK, leaving out the `revoke` identities (section 6). A live secret
    /// with no readable version refuses the rotation, unless `options` allows destroying
    /// it: it is then destroyed in the same entry, before the rotation (section 7.3), and
    /// reported.
    ///
    /// # Errors
    /// `Authority` for a non-owner or an owner with no root wrap, `Unreadable`, a storage
    /// failure, or `PartiallyApplied` when the entry landed but the trust record did not move.
    pub fn set_rotate(
        &mut self,
        signer: &Identity,
        set: &str,
        revoke: &[&str],
        options: RotateOptions,
    ) -> Result<RotationReport, StoreError> {
        self.require(signer, Need::Owner)?;
        let set_id = self.set_id(set)?;
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let rk = keys
            .root()
            .ok_or(StoreError::Authority("the signer has no root wrap"))?;
        let plan = rotation::plan(&self.state, &self.catalog, &keys, &[set_id])?;
        plan.allow(options)?;
        let (mut ops, delete_blobs) = destroy_ops(&self.state, &plan.doomed);
        ops.push(rotate_op(
            &self.state,
            &keys,
            &set_id,
            (rk, self.state.root.epoch),
            revoke,
            plan.names(&set_id),
        )?);
        drop(keys);
        let extra = Append {
            delete_blobs,
            ..Append::default()
        };
        let appended = self.commit(signer, ops, &extra);
        finish(
            appended,
            RotationReport {
                destroyed: plan.doomed,
                dropped_password_wraps: 0,
            },
        )
    }
}
