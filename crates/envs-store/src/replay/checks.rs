//! Section 6 checks on every wrap and sealed key, and the section 2 bounds they share.

use std::collections::HashSet;

use envs_core::op::{PasswordWrap, RecipientWrap, Role, Target, Uuid, Wrap};
use envs_core::rules::{valid_u32, valid_uuid_v7};
use envs_crypto::envelope::{self, FORMAT_V5};
use envs_crypto::kdf::Argon2Cost;

use super::state::CatalogState;

pub type Checked<T> = Result<T, &'static str>;

const KEY_ENVELOPE_LEN: usize = 82;
const NONCE_LEN: usize = 24;
pub const MAX_LABEL: usize = 255;

#[must_use]
pub fn root_target(epoch: u32) -> Target {
    let mut t = [0u8; 20];
    t[16..].copy_from_slice(&epoch.to_be_bytes());
    t
}

#[must_use]
pub fn set_target(set_id: &Uuid, epoch: u32) -> Target {
    let mut t = [0u8; 20];
    t[..16].copy_from_slice(set_id);
    t[16..].copy_from_slice(&epoch.to_be_bytes());
    t
}

/// Epochs, m, t and p stay below 2^32.
pub fn epoch32(value: u64) -> Checked<u32> {
    if !valid_u32(value) {
        return Err("an epoch is not below 2^32");
    }
    u32::try_from(value).map_err(|_| "an epoch is not below 2^32")
}

fn cost32(value: u64, what: &'static str) -> Checked<u32> {
    if !valid_u32(value) {
        return Err(what);
    }
    u32::try_from(value).map_err(|_| what)
}

/// A fingerprint is 52 characters of the lowercase RFC 4648 base32 alphabet.
pub fn fingerprint_text(fp: &str) -> Checked<()> {
    let ok = fp.len() == 52
        && fp
            .bytes()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c));
    if ok {
        Ok(())
    } else {
        Err("a fingerprint is not 52 characters of lowercase base32")
    }
}

fn header(bytes: &[u8], key_epoch: u32) -> Checked<()> {
    let parsed = envelope::parse(bytes).map_err(|_| "an envelope is malformed")?;
    if parsed.format != FORMAT_V5 || parsed.nonce.len() != NONCE_LEN {
        return Err("an envelope is not format 2 with a 24-byte nonce");
    }
    if parsed.key_epoch != key_epoch {
        return Err("an envelope header has the wrong key_epoch");
    }
    Ok(())
}

/// An envelope of a 32-byte key: 82 bytes, format 2, nonce 24, the expected `key_epoch`.
pub fn key_envelope(bytes: &[u8], key_epoch: u32) -> Checked<()> {
    if bytes.len() != KEY_ENVELOPE_LEN {
        return Err("a key envelope is not 82 bytes");
    }
    header(bytes, key_epoch)
}

/// `sealed_aliases`: `50 + 256k` bytes, format 2, nonce 24, the set's current epoch.
pub fn aliases_envelope(bytes: &[u8], key_epoch: u32) -> Checked<()> {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if !envs_core::rules::valid_sealed_len(len) {
        return Err("sealed_aliases is not 50 + 256k bytes");
    }
    header(bytes, key_epoch)
}

/// Argon2id bounds of section 7.2, from the stored u64 values.
///
/// # Errors
/// When a value is not below 2^32 or outside the bounds.
pub fn password_cost(w: &PasswordWrap) -> Checked<Argon2Cost> {
    let cost = Argon2Cost {
        m_kib: cost32(w.m, "m is not below 2^32")?,
        t: cost32(w.t, "t is not below 2^32")?,
        p: cost32(w.p, "p is not below 2^32")?,
    };
    cost.checked()
        .map_err(|_| "password wrap cost is out of bounds")
}

fn new_wrap_id(state: &mut CatalogState, id: &Uuid) -> Checked<()> {
    if !valid_uuid_v7(id) {
        return Err("a wrap_id is not a UUIDv7");
    }
    if !state.wrap_ids.insert(*id) {
        return Err("a wrap_id is reused");
    }
    Ok(())
}

/// A recipient wrap: new id, the expected target, a holder that exists and is not removed,
/// and an owner when `owners_only`.
pub fn recipient(
    state: &mut CatalogState,
    w: &RecipientWrap,
    target: &Target,
    owners_only: bool,
) -> Checked<()> {
    new_wrap_id(state, &w.wrap_id)?;
    if w.target != *target {
        return Err("a wrap names the wrong target");
    }
    fingerprint_text(&w.holder)?;
    match state.identities.get(&w.holder).map(|i| i.role) {
        None => Err("a recipient wrap names an unknown identity"),
        Some(None) => Err("a recipient wrap names a removed identity"),
        Some(Some(role)) if owners_only && role != Role::Owner => {
            Err("a recipient root wrap names a non-owner")
        }
        Some(Some(_)) => Ok(()),
    }
}

/// A recovery or passphrase wrap: root only, new id and salt, bounded cost, `key_epoch` 0.
pub fn password(state: &mut CatalogState, w: &PasswordWrap, target: &Target) -> Checked<()> {
    new_wrap_id(state, &w.wrap_id)?;
    if w.target != *target {
        return Err("a wrap names the wrong target");
    }
    password_cost(w)?;
    if !state.salts.insert(w.salt) {
        return Err("a password wrap salt is reused");
    }
    key_envelope(&w.wrapped, 0)?;
    if w.kind == envs_core::op::PasswordKind::Passphrase {
        state.passphrase_wraps.push(w.clone());
    }
    Ok(())
}

/// A full root wrap list: owners only, at least one recipient, one wrap per holder.
pub fn root_wraps(state: &mut CatalogState, wraps: &[Wrap], epoch: u32) -> Checked<()> {
    let target = root_target(epoch);
    let mut holders = HashSet::new();
    for wrap in wraps {
        match wrap {
            Wrap::Recipient(w) => {
                recipient(state, w, &target, true)?;
                if !holders.insert(w.holder.as_str()) {
                    return Err("a target holds two recipient wraps for one holder");
                }
            }
            Wrap::Password(w) => password(state, w, &target)?,
        }
    }
    if holders.is_empty() {
        return Err("root wraps hold no recipient wrap");
    }
    Ok(())
}

/// A set wrap list: recipient wraps only, one per holder.
pub fn set_wraps(
    state: &mut CatalogState,
    wraps: &[Wrap],
    set_id: &Uuid,
    epoch: u32,
) -> Checked<Vec<RecipientWrap>> {
    let target = set_target(set_id, epoch);
    let mut holders = HashSet::new();
    let mut out = Vec::with_capacity(wraps.len());
    for wrap in wraps {
        let Wrap::Recipient(w) = wrap else {
            return Err("a password wrap appears outside the root");
        };
        recipient(state, w, &target, false)?;
        if !holders.insert(w.holder.clone()) {
            return Err("a target holds two recipient wraps for one holder");
        }
        out.push(w.clone());
    }
    Ok(out)
}
