//! Writers of `identity.add` and `identity.role`, with the runs section 6 requires.

use envs_core::op::{Op, Role, RoleChange, Uuid};
use envs_crypto::identity::{Identity, fingerprint};

use super::recipient;
use super::root::{plan_all, root_rotate_ops};
use super::rotation::{self, RotationReport, destroy_ops};
use super::sets::rotate_op;
use crate::error::StoreError;
use crate::file::Append;
use crate::keys::{Keys, Unlock};
use crate::replay::root_target;
use crate::session::{Need, Session};

impl Session {
    /// Adds an identity. A new owner gets a root wrap in the same entry. Returns its
    /// fingerprint.
    ///
    /// # Errors
    /// `Authority` for a non-owner; the replay refuses reused or weak keys.
    pub fn identity_add(
        &mut self,
        signer: &Identity,
        x25519: &[u8; 32],
        ed25519: &[u8; 32],
        role: Role,
        label: &str,
    ) -> Result<String, StoreError> {
        self.require(signer, Need::Owner)?;
        let fp = fingerprint(x25519, ed25519);
        let mut ops = vec![Op::IdentityAdd {
            x25519: *x25519,
            ed25519: *ed25519,
            role,
            label: label.to_owned(),
        }];
        if role == Role::Owner {
            let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
            let rk = keys
                .root()
                .ok_or(StoreError::Authority("the signer has no root wrap"))?;
            let wrap = recipient(
                &self.state.catalog_id,
                &root_target(self.state.root.epoch),
                &fp,
                x25519,
                rk,
            )?;
            ops.push(Op::RootGrant(wrap));
        }
        self.commit(signer, ops, &Append::default())?;
        Ok(fp)
    }

    /// Changes an identity's role. Lowering or removing an owner rotates the root and every
    /// set; removing a non-owner rotates every set it holds without it (section 6).
    ///
    /// A live secret with no readable version in a rotated set is destroyed first (section
    /// 7.3): in the same entry before `identity.role` for a non-owner, and in a separate
    /// entry before it for an owner, whose entry may hold nothing else. The report names
    /// them and counts the recovery and passphrase wraps a root rotation dropped.
    ///
    /// # Errors
    /// `Authority` for a non-owner or when an owner lowers itself; `Input` for an unknown or
    /// removed identity.
    pub fn identity_role(
        &mut self,
        signer: &Identity,
        target: &str,
        change: RoleChange,
    ) -> Result<RotationReport, StoreError> {
        self.require(signer, Need::Owner)?;
        let before = self
            .state
            .role_of(target)
            .ok_or(StoreError::Input("unknown or removed identity"))?;
        let rank = |role: Option<Role>| match role {
            Some(Role::Owner) => 3,
            Some(Role::Writer) => 2,
            Some(Role::Reader) => 1,
            None => 0,
        };
        let after = match change {
            RoleChange::To(role) => Some(role),
            RoleChange::Removed => None,
        };
        if rank(after) < rank(Some(before)) && target == signer.fingerprint() {
            return Err(StoreError::Authority(
                "an owner cannot lower or remove itself",
            ));
        }
        let role_op = Op::IdentityRole {
            fingerprint: target.to_owned(),
            change,
        };
        if before == Role::Owner && change != RoleChange::To(Role::Owner) {
            return self.lower_owner(signer, target, role_op);
        }
        if change != RoleChange::Removed {
            self.commit(signer, vec![role_op], &Append::default())?;
            return Ok(RotationReport::default());
        }
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let rk = keys
            .root()
            .ok_or(StoreError::Authority("the signer has no root wrap"))?;
        let held: Vec<Uuid> = self
            .state
            .sets
            .values()
            .filter(|s| s.current().wraps.iter().any(|w| w.holder == target))
            .map(|s| s.id)
            .collect();
        let plan = rotation::plan(&self.state, &self.catalog, &keys, &held)?;
        let (mut ops, delete_blobs) = destroy_ops(&self.state, &plan.doomed);
        ops.push(role_op);
        for set_id in &held {
            ops.push(rotate_op(
                &self.state,
                &keys,
                set_id,
                (rk, self.state.root.epoch),
                &[target],
                plan.names(set_id),
            )?);
        }
        drop(keys);
        let extra = Append {
            delete_blobs,
            ..Append::default()
        };
        self.commit(signer, ops, &extra)?;
        Ok(RotationReport {
            destroyed: plan.doomed,
            dropped_password_wraps: 0,
        })
    }

    /// Lowering or removing an owner: the destroys section 7.3 needs go in their own entry
    /// first, because the lowering entry may hold nothing but its root and set rotations.
    fn lower_owner(
        &mut self,
        signer: &Identity,
        target: &str,
        role_op: Op,
    ) -> Result<RotationReport, StoreError> {
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        if keys.root().is_none() {
            return Err(StoreError::Authority("the signer has no root wrap"));
        }
        let doomed = plan_all(&self.state, &self.catalog, &keys)?.doomed;
        drop(keys);
        if !doomed.is_empty() {
            let (ops, delete_blobs) = destroy_ops(&self.state, &doomed);
            let extra = Append {
                delete_blobs,
                ..Append::default()
            };
            self.commit(signer, ops, &extra)?;
        }
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let plan = plan_all(&self.state, &self.catalog, &keys)?;
        if !plan.doomed.is_empty() {
            return Err(StoreError::Conflict);
        }
        let (rotation, dropped) = root_rotate_ops(&self.state, &keys, &[target], &plan)?;
        drop(keys);
        let mut ops = vec![role_op];
        ops.extend(rotation);
        self.commit(signer, ops, &Append::default())?;
        Ok(RotationReport {
            destroyed: doomed,
            dropped_password_wraps: dropped,
        })
    }
}
