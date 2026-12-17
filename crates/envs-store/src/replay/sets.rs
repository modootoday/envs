//! `set.create`, `set.grant` and `set.rotate` (sections 6 and 7.1).

use std::collections::HashSet;

use envs_core::op::{Mac, RecipientWrap, Uuid, Wrap};
use envs_core::rules::{valid_set_name, valid_uuid_v7};

use super::Ctx;
use super::checks::{self, Checked, epoch32, key_envelope, set_target};
use super::state::{CatalogState, SetEpochRec, SetRec};

pub(super) struct Create<'a> {
    pub set_id: &'a Uuid,
    pub name: &'a str,
    pub dek_under_root: &'a [u8],
    pub dek_commit: &'a Mac,
    pub wraps: &'a [Wrap],
}

pub(super) fn create(state: &mut CatalogState, ctx: &Ctx<'_>, op: &Create<'_>) -> Checked<()> {
    ctx.owner()?;
    if !valid_uuid_v7(op.set_id) {
        return Err("set_id is not a UUIDv7");
    }
    if state.sets.contains_key(op.set_id) {
        return Err("set_id is not new");
    }
    if !valid_set_name(op.name) {
        return Err("set name does not match [a-z0-9][a-z0-9._-]{0,62}");
    }
    if state.set_by_name(op.name).is_some() {
        return Err("set name is not unique");
    }
    key_envelope(op.dek_under_root, state.root.epoch)?;
    let wraps = checks::set_wraps(state, op.wraps, op.set_id, 1)?;
    state.set_names.insert(op.name.to_owned(), *op.set_id);
    state.sets.insert(
        *op.set_id,
        SetRec {
            id: *op.set_id,
            name: op.name.to_owned(),
            epochs: vec![SetEpochRec {
                epoch: 1,
                root_epoch: state.root.epoch,
                dek_under_root: op.dek_under_root.to_vec(),
                dek_commit: *op.dek_commit,
                prev_under_new: None,
                wraps,
            }],
        },
    );
    Ok(())
}

pub(super) fn grant(
    state: &mut CatalogState,
    ctx: &Ctx<'_>,
    set_id: &Uuid,
    w: &RecipientWrap,
) -> Checked<()> {
    ctx.owner()?;
    let epoch = state
        .sets
        .get(set_id)
        .ok_or("the set does not exist")?
        .epoch();
    checks::recipient(state, w, &set_target(set_id, epoch), false)?;
    if state.holds(&w.holder, set_id) {
        return Err("set.grant names an identity that already holds the set");
    }
    if let Some(set) = state.sets.get_mut(set_id) {
        set.epochs
            .last_mut()
            .ok_or("the set has no epoch")?
            .wraps
            .push(w.clone());
    }
    Ok(())
}

pub(super) struct Rotate<'a> {
    pub set_id: &'a Uuid,
    pub epoch: u64,
    pub dek_under_root: &'a [u8],
    pub dek_commit: &'a Mac,
    pub prev_under_new: &'a [u8],
    pub wraps: &'a [Wrap],
    pub renames: &'a [(Uuid, Mac)],
}

pub(super) fn rotate(state: &mut CatalogState, ctx: &Ctx<'_>, op: &Rotate<'_>) -> Checked<()> {
    ctx.owner()?;
    let old = state
        .sets
        .get(op.set_id)
        .ok_or("the set does not exist")?
        .epoch();
    let epoch = epoch32(op.epoch)?;
    if Some(epoch) != old.checked_add(1) {
        return Err("set.rotate epoch is not the set epoch plus 1");
    }
    key_envelope(op.dek_under_root, state.root.epoch)?;
    key_envelope(op.prev_under_new, epoch)?;
    let wraps = checks::set_wraps(state, op.wraps, op.set_id, epoch)?;
    let live: Vec<Uuid> = state
        .secrets
        .values()
        .filter(|s| s.set_id == *op.set_id && s.is_live())
        .map(|s| s.id)
        .collect();
    if live.len() != op.renames.len() || live.iter().zip(op.renames).any(|(a, (b, _))| a != b) {
        return Err("renames do not list exactly the live secrets of the set, sorted");
    }
    let mut macs = HashSet::new();
    if !op.renames.iter().all(|(_, mac)| macs.insert(*mac)) {
        return Err("renames repeat a name_mac");
    }
    for (id, _) in op.renames {
        if let Some(secret) = state.secrets.get(id) {
            state.live_index.remove(&(*op.set_id, secret.name_mac));
        }
    }
    for (id, mac) in op.renames {
        if let Some(secret) = state.secrets.get_mut(id) {
            secret.name_mac = *mac;
            state.live_index.insert((*op.set_id, *mac), *id);
        }
    }
    let root_epoch = state.root.epoch;
    if let Some(set) = state.sets.get_mut(op.set_id) {
        set.epochs.push(SetEpochRec {
            epoch,
            root_epoch,
            dek_under_root: op.dek_under_root.to_vec(),
            dek_commit: *op.dek_commit,
            prev_under_new: Some(op.prev_under_new.to_vec()),
            wraps,
        });
    }
    Ok(())
}
