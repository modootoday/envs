//! Log replay (sections 4, 5 and 6): a pure state machine over the stored rows. It never
//! opens an envelope, so no read failure can change whether the log is valid.

mod checks;
mod entry;
mod identity;
mod order;
mod root;
mod sets;
pub mod state;
mod versions;

use envs_core::op::{Op, Role, Uuid};

use crate::error::ReplayError;
use crate::file::LogRow;
use checks::Checked;
pub use checks::{password_cost, root_target, set_target};
pub use state::CatalogState;

/// What every operation rule sees: the entry, the signer and its role before the entry.
pub(crate) struct Ctx<'a> {
    pub seq: u64,
    pub signer: &'a str,
    pub role: Role,
    pub ops: &'a [Op],
    pub index: usize,
}

impl Ctx<'_> {
    fn owner(&self) -> Checked<()> {
        if self.role == Role::Owner {
            Ok(())
        } else {
            Err("only an owner may sign this operation")
        }
    }

    /// An owner, or a writer that holds the set in the state left by the earlier operations.
    fn may_write(&self, state: &CatalogState, set_id: &Uuid) -> Checked<()> {
        if !state.sets.contains_key(set_id) {
            return Err("the set does not exist");
        }
        let ok = self.role == Role::Owner
            || (self.role == Role::Writer && state.holds(self.signer, set_id));
        if ok {
            Ok(())
        } else {
            Err("the signer neither owns nor holds the set as a writer")
        }
    }
}

/// Replays the whole log against the `meta` catalog id.
///
/// # Errors
/// The first replay failure, with the sequence it happened at.
pub fn replay(catalog_id: &Uuid, rows: &[LogRow]) -> Result<CatalogState, ReplayError> {
    let (first, rest) = rows.split_first().ok_or(ReplayError {
        seq: 1,
        reason: "the log is empty",
    })?;
    let mut state = entry::genesis(catalog_id, first)?;
    for row in rest {
        entry::apply(&mut state, row)?;
    }
    Ok(state)
}

/// Applies one more row to a verified state, all or nothing.
///
/// # Errors
/// A replay failure; `state` is then unchanged.
pub fn apply(state: &mut CatalogState, row: &LogRow) -> Result<(), ReplayError> {
    let mut next = state.clone();
    entry::apply(&mut next, row)?;
    *state = next;
    Ok(())
}

fn apply_op(state: &mut CatalogState, ctx: &Ctx<'_>) -> Checked<()> {
    match &ctx.ops[ctx.index] {
        Op::Genesis { .. } => Err("genesis appears after seq 1"),
        Op::IdentityAdd {
            x25519,
            ed25519,
            role,
            label,
        } => identity::add(state, ctx, x25519, ed25519, *role, label),
        Op::IdentityRole {
            fingerprint,
            change,
        } => identity::role(state, ctx, fingerprint, *change),
        Op::RootRotate { epoch, root_wraps } => root::rotate(state, ctx, *epoch, root_wraps),
        Op::RecoveryAdd(w) => root::recovery_add(state, ctx, w),
        Op::RootGrant(w) => root::grant(state, ctx, w),
        Op::SetCreate {
            set_id,
            name,
            dek_under_root,
            dek_commit,
            wraps,
        } => sets::create(
            state,
            ctx,
            &sets::Create {
                set_id,
                name,
                dek_under_root,
                dek_commit,
                wraps,
            },
        ),
        Op::SetGrant { set_id, wrap } => sets::grant(state, ctx, set_id, wrap),
        Op::SetRotate {
            set_id,
            epoch,
            dek_under_root,
            dek_commit,
            prev_under_new,
            wraps,
            renames,
        } => sets::rotate(
            state,
            ctx,
            &sets::Rotate {
                set_id,
                epoch: *epoch,
                dek_under_root,
                dek_commit,
                prev_under_new,
                wraps,
                renames,
            },
        ),
        Op::VersionPut { .. } => versions::put(state, ctx, &ctx.ops[ctx.index]),
        Op::VersionState {
            set_id,
            secret_id,
            number,
            state: to,
            destroy_at,
        } => versions::state(
            state,
            ctx,
            &versions::StateChange {
                set_id,
                secret_id,
                number: *number,
                to: *to,
                destroy_at: destroy_at.as_deref(),
            },
        ),
        Op::AliasSet {
            set_id,
            secret_id,
            sealed_aliases,
        } => versions::alias_set(state, ctx, set_id, secret_id, sealed_aliases),
    }
}
