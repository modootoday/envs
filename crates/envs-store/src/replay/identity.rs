//! `identity.add` and `identity.role` (sections 4 and 6).

use envs_core::op::{Key, Op, Role, RoleChange, Uuid};
use envs_crypto::identity::fingerprint;

use super::Ctx;
use super::checks::{Checked, MAX_LABEL};
use super::entry::check_keys;
use super::order::run_is;
use super::state::{CatalogState, IdentityRec};

pub(super) fn add(
    state: &mut CatalogState,
    ctx: &Ctx<'_>,
    x25519: &Key,
    ed25519: &Key,
    role: Role,
    label: &str,
) -> Checked<()> {
    ctx.owner()?;
    if label.len() > MAX_LABEL {
        return Err("an identity label is longer than 255 bytes");
    }
    check_keys(state, x25519, ed25519)?;
    state.used_keys.insert(*x25519);
    state.used_keys.insert(*ed25519);
    let fp = fingerprint(x25519, ed25519);
    state.identities.insert(
        fp.clone(),
        IdentityRec {
            fingerprint: fp,
            x25519: *x25519,
            ed25519: *ed25519,
            role: Some(role),
            label: label.to_owned(),
            added_by: ctx.signer.to_owned(),
            added_seq: ctx.seq,
        },
    );
    Ok(())
}

const fn rank(role: Option<Role>) -> u8 {
    match role {
        Some(Role::Owner) => 3,
        Some(Role::Writer) => 2,
        Some(Role::Reader) => 1,
        None => 0,
    }
}

pub(super) fn role(
    state: &mut CatalogState,
    ctx: &Ctx<'_>,
    fp: &str,
    change: RoleChange,
) -> Checked<()> {
    ctx.owner()?;
    super::checks::fingerprint_text(fp)?;
    let target = state
        .identities
        .get_mut(fp)
        .ok_or("identity.role names an unknown identity")?;
    let Some(before) = target.role else {
        return Err("identity.role names a removed identity");
    };
    let after = match change {
        RoleChange::To(role) => Some(role),
        RoleChange::Removed => None,
    };
    if fp == ctx.signer && rank(after) < rank(Some(before)) {
        return Err("an owner cannot lower or remove itself");
    }
    target.role = after;
    if state.owner_count() == 0 {
        return Err("identity.role leaves zero owners");
    }
    if before == Role::Owner && after != Some(Role::Owner) {
        let ok = ctx.index == 0
            && matches!(ctx.ops.get(1), Some(Op::RootRotate { .. }))
            && ctx.ops.len() == 2 + state.sets.len();
        if !ok {
            return Err(
                "lowering an owner needs one root.rotate, a set.rotate for every set, and nothing else",
            );
        }
    } else if after.is_none() {
        let held: Vec<Uuid> = state
            .sets
            .values()
            .filter(|s| s.current().wraps.iter().any(|w| w.holder == fp))
            .map(|s| s.id)
            .collect();
        run_is(ctx.ops, ctx.index, &held)?;
    }
    Ok(())
}
