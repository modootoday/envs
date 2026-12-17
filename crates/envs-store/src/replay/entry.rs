//! Entry-level rules (section 5): encoding, sequence, chain, catalog id, time, authority,
//! signature, and the genesis entry.

use std::collections::{BTreeMap, HashMap, HashSet};

use envs_core::op::{Entry, Op, Role, Uuid, decode_entry, encode_entry};
use envs_core::rules::{valid_seq, valid_time, valid_uuid_v7};
use envs_crypto::identity::{check_ed25519_public, check_x25519_public, fingerprint, verify};
use envs_crypto::v5::{entry_hash, entry_message};

use super::checks::{self, Checked, MAX_LABEL};
use super::state::{CatalogState, IdentityRec, RootRec};
use super::{Ctx, apply_op};
use crate::error::ReplayError;
use crate::file::LogRow;

fn decode(row: &LogRow) -> Checked<Entry> {
    let entry = decode_entry(&row.entry)
        .map_err(|_| "entry is not deterministic CBOR of the Appendix A shape")?;
    if encode_entry(&entry) != row.entry {
        return Err("entry does not re-encode to the same bytes");
    }
    Ok(entry)
}

fn common(
    entry: &Entry,
    row: &LogRow,
    catalog_id: &Uuid,
    expected: u64,
    prev: &[u8; 32],
) -> Checked<()> {
    if row.seq != entry.seq {
        return Err("log.seq differs from the seq inside the entry");
    }
    if entry.seq != expected {
        return Err("seq does not grow by exactly one");
    }
    if !valid_seq(entry.seq) {
        return Err("seq is not below 2^53");
    }
    checks::fingerprint_text(&entry.signer)?;
    if entry.catalog_id != *catalog_id {
        return Err("catalog_id differs from meta");
    }
    if entry.prev != *prev {
        return Err("prev is not the previous entry_hash");
    }
    if !valid_time(&entry.time) {
        return Err("time is not a valid section 2 time");
    }
    Ok(())
}

/// Section 4 key checks for a new identity, against every earlier identity's keys.
pub(super) fn check_keys(
    state: &CatalogState,
    x25519: &[u8; 32],
    ed25519: &[u8; 32],
) -> Checked<()> {
    check_ed25519_public(ed25519).map_err(|_| "an Ed25519 public key is refused")?;
    check_x25519_public(x25519).map_err(|_| "an X25519 public key is refused")?;
    if state.used_keys.contains(x25519) || state.used_keys.contains(ed25519) {
        return Err("a public key was used by an earlier identity");
    }
    Ok(())
}

/// Replays the entry at `seq = 1`, which holds exactly one `genesis`.
pub(super) fn genesis(catalog_id: &Uuid, row: &LogRow) -> Result<CatalogState, ReplayError> {
    genesis_checked(catalog_id, row).map_err(|reason| ReplayError { seq: 1, reason })
}

fn genesis_checked(catalog_id: &Uuid, row: &LogRow) -> Checked<CatalogState> {
    let entry = decode(row)?;
    common(&entry, row, catalog_id, 1, &[0; 32])?;
    if !valid_uuid_v7(catalog_id) {
        return Err("catalog_id is not a UUIDv7");
    }
    let [
        Op::Genesis {
            x25519,
            ed25519,
            label,
            root_wraps,
        },
    ] = entry.ops.as_slice()
    else {
        return Err("the first entry does not hold exactly one genesis");
    };
    let hash = entry_hash(&row.entry, &row.sig);
    let mut state = CatalogState {
        catalog_id: *catalog_id,
        genesis_hash: hash,
        hashes: Vec::new(),
        identities: BTreeMap::new(),
        root: RootRec {
            epoch: 1,
            wraps: Vec::new(),
        },
        sets: BTreeMap::new(),
        secrets: BTreeMap::new(),
        used_keys: HashSet::new(),
        wrap_ids: HashSet::new(),
        salts: HashSet::new(),
        payload_hashes: HashSet::new(),
        passphrase_wraps: Vec::new(),
        live_index: HashMap::new(),
        set_names: HashMap::new(),
    };
    check_keys(&state, x25519, ed25519)?;
    let fp = fingerprint(x25519, ed25519);
    if fp != entry.signer {
        return Err("genesis is not signed by the identity it names");
    }
    if label.len() > MAX_LABEL {
        return Err("an identity label is longer than 255 bytes");
    }
    verify(ed25519, &entry_message(&row.entry), &row.sig).map_err(|_| "bad signature")?;
    state.used_keys.insert(*x25519);
    state.used_keys.insert(*ed25519);
    state.identities.insert(
        fp.clone(),
        IdentityRec {
            fingerprint: fp.clone(),
            x25519: *x25519,
            ed25519: *ed25519,
            role: Some(Role::Owner),
            label: label.clone(),
            added_by: fp,
            added_seq: 1,
        },
    );
    checks::root_wraps(&mut state, root_wraps, 1)?;
    state.root.wraps.clone_from(root_wraps);
    state.hashes.push(hash);
    Ok(state)
}

/// Replays one entry after genesis onto `state`. On failure `state` is left half applied;
/// callers discard it.
pub(super) fn apply(state: &mut CatalogState, row: &LogRow) -> Result<(), ReplayError> {
    let seq = state.head_seq() + 1;
    apply_checked(state, row, seq).map_err(|reason| ReplayError { seq, reason })
}

fn apply_checked(state: &mut CatalogState, row: &LogRow, seq: u64) -> Checked<()> {
    let entry = decode(row)?;
    let catalog_id = state.catalog_id;
    common(&entry, row, &catalog_id, seq, &state.head_hash())?;
    let signer = state
        .identities
        .get(&entry.signer)
        .ok_or("the signer is not a known identity")?;
    let Some(role @ (Role::Owner | Role::Writer)) = signer.role else {
        return Err("the signer is not an owner or a writer");
    };
    verify(&signer.ed25519, &entry_message(&row.entry), &row.sig).map_err(|_| "bad signature")?;
    for index in 0..entry.ops.len() {
        let ctx = Ctx {
            seq,
            signer: &entry.signer,
            role,
            ops: &entry.ops,
            index,
        };
        apply_op(state, &ctx)?;
    }
    state.hashes.push(entry_hash(&row.entry, &row.sig));
    Ok(())
}
