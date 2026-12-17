//! Writers of `identity.add` and `identity.role`, with the runs section 6 requires.

use envs_core::op::{Op, Role, RoleChange, Uuid};
use envs_crypto::identity::{Identity, fingerprint};

use super::recipient;
use super::root::root_rotate_ops;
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
    /// # Errors
    /// `Authority` for a non-owner or when an owner lowers itself; `Input` for an unknown or
    /// removed identity.
    pub fn identity_role(
        &mut self,
        signer: &Identity,
        target: &str,
        change: RoleChange,
    ) -> Result<(), StoreError> {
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
        let mut ops = vec![Op::IdentityRole {
            fingerprint: target.to_owned(),
            change,
        }];
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        if before == Role::Owner && change != RoleChange::To(Role::Owner) {
            if keys.root().is_none() {
                return Err(StoreError::Authority("the signer has no root wrap"));
            }
            ops.extend(root_rotate_ops(
                &self.state,
                &self.catalog,
                &keys,
                &[target],
            )?);
        } else if change == RoleChange::Removed {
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
            for set_id in &held {
                ops.push(rotate_op(
                    &self.state,
                    &self.catalog,
                    &keys,
                    set_id,
                    (rk, self.state.root.epoch),
                    &[target],
                )?);
            }
        }
        drop(keys);
        self.commit(signer, ops, &Append::default())?;
        Ok(())
    }
}
