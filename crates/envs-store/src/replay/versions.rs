//! `version.put`, `version.state` and `alias.set` (sections 6 and 7.4).

use envs_core::op::{Op, State, Uuid};
use envs_core::rules::{valid_sealed_len, valid_seq, valid_time, valid_uuid_v7};

use super::Ctx;
use super::checks::{Checked, aliases_envelope};
use super::state::{AliasRec, CatalogState, SecretRec, VersionRec};

pub(super) fn put(state: &mut CatalogState, ctx: &Ctx<'_>, op: &Op) -> Checked<()> {
    let Op::VersionPut {
        set_id,
        secret_id,
        name_mac,
        number,
        epoch,
        payload_hash,
        payload_len,
        expires_at,
    } = op
    else {
        return Err("not a version.put");
    };
    ctx.may_write(state, set_id)?;
    let set_epoch = state
        .sets
        .get(set_id)
        .ok_or("the set does not exist")?
        .epoch();
    if *epoch != u64::from(set_epoch) {
        return Err("version.put epoch is not the set's current epoch");
    }
    if !valid_seq(*number) {
        return Err("a version number is not below 2^53");
    }
    if !valid_sealed_len(*payload_len) {
        return Err("payload_len is not 50 + 256k");
    }
    if let Some(at) = expires_at
        && !valid_time(at)
    {
        return Err("expires_at is not a valid section 2 time");
    }
    if !state.payload_hashes.insert(*payload_hash) {
        return Err("payload_hash appeared in an earlier version.put");
    }
    let version = VersionRec {
        number: *number,
        epoch: set_epoch,
        payload_hash: *payload_hash,
        payload_len: *payload_len,
        expires_at: expires_at.clone(),
        state: State::Enabled,
        destroy_at: None,
    };
    if let Some(secret) = state.secrets.get(secret_id) {
        if secret.set_id != *set_id || !secret.is_live() {
            return Err("version.put names a secret that is not live in this set");
        }
        if secret.name_mac != *name_mac {
            return Err("version.put name_mac differs from the secret's current name_mac");
        }
        let next = u64::try_from(secret.versions.len()).unwrap_or(u64::MAX) + 1;
        if *number != next {
            return Err("version.put number is not the last number plus 1");
        }
        if let Some(secret) = state.secrets.get_mut(secret_id) {
            secret.versions.push(version);
        }
        return Ok(());
    }
    if !valid_uuid_v7(secret_id) {
        return Err("secret_id is not a UUIDv7");
    }
    if *number != 1 {
        return Err("the first version of a secret is not number 1");
    }
    if state.live_secret(set_id, name_mac).is_some() {
        return Err("name_mac equals that of a live secret of the set");
    }
    state.live_index.insert((*set_id, *name_mac), *secret_id);
    state.secrets.insert(
        *secret_id,
        SecretRec {
            id: *secret_id,
            set_id: *set_id,
            name_mac: *name_mac,
            versions: vec![version],
            aliases: None,
        },
    );
    Ok(())
}

pub(super) struct StateChange<'a> {
    pub set_id: &'a Uuid,
    pub secret_id: &'a Uuid,
    pub number: u64,
    pub to: State,
    pub destroy_at: Option<&'a str>,
}

pub(super) fn state(state: &mut CatalogState, ctx: &Ctx<'_>, op: &StateChange<'_>) -> Checked<()> {
    ctx.may_write(state, op.set_id)?;
    let scheduled = op.to == State::DestroyScheduled;
    match op.destroy_at {
        Some(at) if !valid_time(at) => return Err("destroy_at is not a valid section 2 time"),
        Some(_) if !scheduled => return Err("destroy_at is set without destroy_scheduled"),
        None if scheduled => return Err("destroy_scheduled has no destroy_at"),
        _ => {}
    }
    let secret = state
        .secrets
        .get_mut(op.secret_id)
        .filter(|s| s.set_id == *op.set_id)
        .ok_or("version.state names a secret not in this set")?;
    let index = usize::try_from(op.number.wrapping_sub(1)).map_err(|_| "no such version")?;
    let version = secret
        .versions
        .get_mut(index)
        .ok_or("version.state names a version that does not exist")?;
    if version.state == State::Destroyed {
        return Err("version.state names a destroyed version");
    }
    version.state = op.to;
    version.destroy_at = op.destroy_at.map(str::to_owned);
    if !secret.is_live() {
        let key = (secret.set_id, secret.name_mac);
        if state.live_index.get(&key) == Some(&secret.id) {
            state.live_index.remove(&key);
        }
    }
    Ok(())
}

pub(super) fn alias_set(
    state: &mut CatalogState,
    ctx: &Ctx<'_>,
    set_id: &Uuid,
    secret_id: &Uuid,
    sealed: &[u8],
) -> Checked<()> {
    ctx.may_write(state, set_id)?;
    let epoch = state
        .sets
        .get(set_id)
        .ok_or("the set does not exist")?
        .epoch();
    aliases_envelope(sealed, epoch)?;
    let secret = state
        .secrets
        .get_mut(secret_id)
        .filter(|s| s.set_id == *set_id && s.is_live())
        .ok_or("alias.set names a secret that is not live in this set")?;
    secret.aliases = Some(AliasRec {
        sealed: sealed.to_vec(),
        seq: ctx.seq,
        epoch,
    });
    Ok(())
}
