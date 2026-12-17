//! Writers of `root.rotate`, `recovery.add` and `root.grant` (sections 6 and 7.2).

use envs_core::op::{Op, PasswordKind, PasswordWrap, Role, Uuid, Wrap};
use envs_crypto::identity::Identity;
use envs_crypto::kdf::Argon2Cost;
use envs_crypto::recovery::{self, Method};
use envs_crypto::{Key32, random};
use zeroize::Zeroizing;

use super::recipient;
use super::rotation::{self, Plan, RotateOptions, RotationReport, destroy_ops, finish};
use super::sets::rotate_op;
use crate::error::StoreError;
use crate::file::{Append, Catalog};
use crate::ids;
use crate::keys::{Keys, Unlock};
use crate::replay::{CatalogState, password_cost, root_target};
use crate::session::{Need, Session};

/// `root.rotate` to a new RK wrapped for every owner except `drop`, then a `set.rotate` for
/// every set in ascending `set_id` order, keeping the secrets `plan` names. Recovery and
/// passphrase wraps are dropped (section 1); returns how many with the operations.
pub(super) fn root_rotate_ops(
    state: &CatalogState,
    keys: &Keys<'_>,
    drop: &[&str],
    plan: &Plan,
) -> Result<(Vec<Op>, usize), StoreError> {
    let epoch = state
        .root
        .epoch
        .checked_add(1)
        .ok_or(StoreError::Input("the root epoch is exhausted"))?;
    let rk = Key32::random()?;
    let target = root_target(epoch);
    let mut root_wraps = Vec::new();
    for id in state.identities.values() {
        if id.role == Some(Role::Owner) && !drop.contains(&id.fingerprint.as_str()) {
            root_wraps.push(Wrap::Recipient(recipient(
                &state.catalog_id,
                &target,
                &id.fingerprint,
                &id.x25519,
                &rk,
            )?));
        }
    }
    let mut ops = vec![Op::RootRotate {
        epoch: u64::from(epoch),
        root_wraps,
    }];
    for set_id in state.sets.keys() {
        ops.push(rotate_op(
            state,
            keys,
            set_id,
            (&rk, epoch),
            drop,
            plan.names(set_id),
        )?);
    }
    let dropped = state
        .root
        .wraps
        .iter()
        .filter(|w| matches!(w, Wrap::Password(_)))
        .count();
    Ok((ops, dropped))
}

/// The plan for rotating every set, so a root rotation can destroy first what no one reads.
pub(super) fn plan_all(
    state: &CatalogState,
    catalog: &Catalog,
    keys: &Keys<'_>,
) -> Result<Plan, StoreError> {
    let every: Vec<Uuid> = state.sets.keys().copied().collect();
    rotation::plan(state, catalog, keys, &every)
}

fn password_wrap(
    state: &CatalogState,
    kind: PasswordKind,
    input: &[u8],
    rk: &Key32,
) -> Result<PasswordWrap, StoreError> {
    let wrap_id = ids::uuid_v7()?;
    let salt: [u8; 16] = random::bytes()?;
    let target = root_target(state.root.epoch);
    let cost = Argon2Cost::WRITE;
    let method = match kind {
        PasswordKind::Recovery => Method::Recovery,
        PasswordKind::Passphrase => Method::Passphrase,
    };
    let context = recovery::wrap_context(&state.catalog_id, &target, &wrap_id, method, &salt, cost);
    let wrapped = recovery::seal(input, &salt, cost, rk, &context)?;
    Ok(PasswordWrap {
        wrap_id,
        target,
        kind,
        salt,
        m: u64::from(cost.m_kib),
        t: u64::from(cost.t),
        p: u64::from(cost.p),
        wrapped,
    })
}

impl Session {
    /// A new root key and a new DEK for every set. Every recovery and passphrase wrap is
    /// dropped and counted in the report. A live secret with no readable version refuses
    /// the rotation, unless `options` allows destroying it first in the same entry (section
    /// 7.3).
    ///
    /// # Errors
    /// `Authority` for a non-owner or an owner with no root wrap, `Unreadable`, a storage
    /// failure, or `PartiallyApplied` when the entry landed but the trust record did not move.
    pub fn root_rotate(
        &mut self,
        signer: &Identity,
        options: RotateOptions,
    ) -> Result<RotationReport, StoreError> {
        self.require(signer, Need::Owner)?;
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        if keys.root().is_none() {
            return Err(StoreError::Authority("the signer has no root wrap"));
        }
        let plan = plan_all(&self.state, &self.catalog, &keys)?;
        plan.allow(options)?;
        let (mut ops, delete_blobs) = destroy_ops(&self.state, &plan.doomed);
        let (rotation, dropped) = root_rotate_ops(&self.state, &keys, &[], &plan)?;
        ops.extend(rotation);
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
                dropped_password_wraps: dropped,
            },
        )
    }

    /// Adds a recovery-code root wrap and returns the new code. The code is never stored.
    ///
    /// # Errors
    /// `Authority` for a non-owner or an owner with no root wrap.
    pub fn recovery_add(&mut self, signer: &Identity) -> Result<Zeroizing<String>, StoreError> {
        self.require(signer, Need::Owner)?;
        let code = recovery::new_code()?;
        let input = recovery::normalise(&code)?;
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let rk = keys
            .root()
            .ok_or(StoreError::Authority("the signer has no root wrap"))?;
        let wrap = password_wrap(&self.state, PasswordKind::Recovery, &input, rk)?;
        drop(keys);
        self.commit(signer, vec![Op::RecoveryAdd(wrap)], &Append::default())?;
        Ok(code)
    }

    /// Adds a passphrase root wrap. Refuses a passphrase that opens any earlier passphrase
    /// wrap in the log (section 7.2).
    ///
    /// # Errors
    /// `Input` for a refused or reused passphrase, `Authority` as for `recovery_add`.
    pub fn passphrase_add(
        &mut self,
        signer: &Identity,
        passphrase: &str,
    ) -> Result<(), StoreError> {
        self.require(signer, Need::Owner)?;
        let input = recovery::passphrase_for_writer(passphrase)?;
        for w in &self.state.passphrase_wraps {
            let cost = password_cost(w).map_err(StoreError::Input)?;
            let context = recovery::wrap_context(
                &self.state.catalog_id,
                &w.target,
                &w.wrap_id,
                Method::Passphrase,
                &w.salt,
                cost,
            );
            if recovery::open(&input, &w.salt, cost, &w.wrapped, &context).is_ok() {
                return Err(StoreError::Input("this passphrase was used before"));
            }
        }
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let rk = keys
            .root()
            .ok_or(StoreError::Authority("the signer has no root wrap"))?;
        let wrap = password_wrap(&self.state, PasswordKind::Passphrase, &input, rk)?;
        drop(keys);
        self.commit(signer, vec![Op::RecoveryAdd(wrap)], &Append::default())?;
        Ok(())
    }

    /// Wraps the root key for an owner that has no root wrap.
    ///
    /// # Errors
    /// `Authority` for a non-owner, `Input` when the holder is not an owner.
    pub fn root_grant(&mut self, signer: &Identity, owner: &str) -> Result<(), StoreError> {
        self.require(signer, Need::Owner)?;
        let op = self.root_grant_op(signer, owner)?;
        self.commit(signer, vec![op], &Append::default())?;
        Ok(())
    }

    pub(super) fn root_grant_op(&self, signer: &Identity, owner: &str) -> Result<Op, StoreError> {
        let id = self
            .state
            .identities
            .get(owner)
            .ok_or(StoreError::Input("unknown identity"))?;
        let keys = Keys::new(&self.state, Unlock::Identity(signer))?;
        let rk = keys
            .root()
            .ok_or(StoreError::Authority("the signer has no root wrap"))?;
        let wrap = recipient(
            &self.state.catalog_id,
            &root_target(self.state.root.epoch),
            owner,
            &id.x25519,
            rk,
        )?;
        Ok(Op::RootGrant(wrap))
    }
}
