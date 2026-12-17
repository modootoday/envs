//! `root.rotate`, `recovery.add` and `root.grant` (section 6).

use envs_core::op::{PasswordWrap, RecipientWrap, Uuid, Wrap};

use super::Ctx;
use super::checks::{self, Checked, epoch32, root_target};
use super::order::run_is;
use super::state::CatalogState;

pub(super) fn rotate(
    state: &mut CatalogState,
    ctx: &Ctx<'_>,
    epoch: u64,
    wraps: &[Wrap],
) -> Checked<()> {
    ctx.owner()?;
    let epoch = epoch32(epoch)?;
    if Some(epoch) != state.root.epoch.checked_add(1) {
        return Err("root.rotate epoch is not the root epoch plus 1");
    }
    checks::root_wraps(state, wraps, epoch)?;
    state.root.epoch = epoch;
    state.root.wraps = wraps.to_vec();
    let every: Vec<Uuid> = state.sets.keys().copied().collect();
    run_is(ctx.ops, ctx.index, &every)
}

pub(super) fn recovery_add(
    state: &mut CatalogState,
    ctx: &Ctx<'_>,
    w: &PasswordWrap,
) -> Checked<()> {
    ctx.owner()?;
    checks::password(state, w, &root_target(state.root.epoch))?;
    state.root.wraps.push(Wrap::Password(w.clone()));
    Ok(())
}

pub(super) fn grant(state: &mut CatalogState, ctx: &Ctx<'_>, w: &RecipientWrap) -> Checked<()> {
    ctx.owner()?;
    let has_one = state
        .root
        .wraps
        .iter()
        .any(|x| matches!(x, Wrap::Recipient(r) if r.holder == w.holder));
    if has_one {
        return Err("root.grant names an owner that already has a root wrap");
    }
    checks::recipient(state, w, &root_target(state.root.epoch), true)?;
    state.root.wraps.push(Wrap::Recipient(w.clone()));
    Ok(())
}
