//! Replay failures: each case takes a valid entry, breaks one rule, re-signs it, and checks
//! that replay refuses it at that sequence.

mod common;

use common::{World, accepted, add, ident, last_row, refused, resign, world};
use envs_core::op::{Op, Role, RoleChange, Wrap};
use envs_store::{LogRow, RotateOptions};

fn before(w: &World) -> envs_store::CatalogState {
    w.session.state().clone()
}

#[test]
fn signature_chain_sequence_and_catalog_id() {
    let mut w = world("chain");
    let state = before(&w);
    w.session
        .version_put(&w.owner, "b", "B", b"x", &envs_store::PutOptions::default())
        .unwrap();
    let row = last_row(&w.session);
    let seq = row.seq;
    accepted(&state, &row);

    let mut bad_sig = row.clone();
    bad_sig.sig[10] ^= 1;
    assert_eq!(refused(&state, &bad_sig).reason, "bad signature");
    assert_eq!(refused(&state, &bad_sig).seq, seq);

    let prev = resign(&row, &w.owner, |e| e.prev[0] ^= 1);
    assert_eq!(
        refused(&state, &prev).reason,
        "prev is not the previous entry_hash"
    );

    let gap = resign(&row, &w.owner, |e| e.seq += 1);
    assert_eq!(
        refused(&state, &gap).reason,
        "seq does not grow by exactly one"
    );

    let mut row_seq = row.clone();
    row_seq.seq += 1;
    assert_eq!(
        refused(&state, &row_seq).reason,
        "log.seq differs from the seq inside the entry"
    );

    let other = resign(&row, &w.owner, |e| e.catalog_id[15] ^= 1);
    assert_eq!(
        refused(&state, &other).reason,
        "catalog_id differs from meta"
    );

    let time = resign(&row, &w.owner, |e| {
        e.time = "0000-01-01T00:00:00.000Z".into();
    });
    assert_eq!(
        refused(&state, &time).reason,
        "time is not a valid section 2 time"
    );
}

#[test]
fn authority() {
    let mut w = world("authority");
    let state = before(&w);
    w.session.set_create(&w.owner, "c", &[]).unwrap();
    let create = last_row(&w.session);
    let by_writer = resign(&create, &w.writer, |e| e.signer = w.writer_fp.clone());
    assert_eq!(
        refused(&state, &by_writer).reason,
        "only an owner may sign this operation"
    );

    let state = before(&w);
    w.session
        .version_put(
            &w.owner,
            "a",
            "TOKEN",
            b"two",
            &envs_store::PutOptions::default(),
        )
        .unwrap();
    let put = last_row(&w.session);
    let by_reader = resign(&put, &w.reader, |e| e.signer = w.reader_fp.clone());
    assert_eq!(
        refused(&state, &by_reader).reason,
        "the signer is not an owner or a writer"
    );
    accepted(
        &state,
        &resign(&put, &w.writer, |e| e.signer = w.writer_fp.clone()),
    );

    let state = before(&w);
    w.session
        .version_put(
            &w.owner,
            "b",
            "OTHER",
            b"x",
            &envs_store::PutOptions::default(),
        )
        .unwrap();
    let put_b = last_row(&w.session);
    let writer_b = resign(&put_b, &w.writer, |e| e.signer = w.writer_fp.clone());
    assert_eq!(
        refused(&state, &writer_b).reason,
        "the signer neither owns nor holds the set as a writer"
    );
}

#[test]
fn runs_after_root_rotate_and_removal() {
    let mut w = world("runs");
    let state = before(&w);
    w.session
        .root_rotate(&w.owner, RotateOptions::default())
        .unwrap();
    let row = last_row(&w.session);
    let missing = resign(&row, &w.owner, |e| {
        e.ops.pop();
    });
    assert_eq!(
        refused(&state, &missing).reason,
        "the set.rotate run is missing a required set"
    );
    let swapped = resign(&row, &w.owner, |e| e.ops.swap(1, 2));
    assert_eq!(
        refused(&state, &swapped).reason,
        "the set.rotate run does not rotate exactly the required sets in order"
    );
    let extra = resign(&row, &w.owner, |e| {
        let copy = e.ops[2].clone();
        e.ops.push(copy);
    });
    assert_eq!(
        refused(&state, &extra).reason,
        "the set.rotate run does not rotate exactly the required sets in order"
    );

    // The reader holds only "a": its removal must rotate "a" and nothing else.
    let state = before(&w);
    let reader_fp = w.reader_fp.clone();
    w.session
        .identity_role(
            &w.owner,
            &reader_fp,
            RoleChange::Removed,
            RotateOptions::default(),
        )
        .unwrap();
    let removal = last_row(&w.session);
    let b_id = state.set_by_name("b").unwrap().id;
    let extra = resign(&removal, &w.owner, |e| {
        let mut copy = e.ops[1].clone();
        if let Op::SetRotate { set_id, .. } = &mut copy {
            *set_id = b_id;
        }
        e.ops.push(copy);
    });
    assert_eq!(
        refused(&state, &extra).reason,
        "the set.rotate run does not rotate exactly the required sets in order"
    );
    let bare = resign(&removal, &w.owner, |e| e.ops.truncate(1));
    assert_eq!(
        refused(&state, &bare).reason,
        "the set.rotate run is missing a required set"
    );

    // A removed identity never regains a role.
    let state = before(&w);
    let writer_fp = w.writer_fp.clone();
    w.session
        .identity_role(
            &w.owner,
            &writer_fp,
            RoleChange::To(Role::Reader),
            RotateOptions::default(),
        )
        .unwrap();
    let change = last_row(&w.session);
    let regain = resign(&change, &w.owner, |e| {
        e.ops[0] = Op::IdentityRole {
            fingerprint: reader_fp.clone(),
            change: RoleChange::To(Role::Writer),
        };
    });
    assert_eq!(
        refused(&state, &regain).reason,
        "identity.role names a removed identity"
    );
}

#[test]
fn owner_cannot_lower_itself() {
    let mut w = world("self");
    let second = ident();
    let second_fp = add(&mut w.session, &w.owner, &second, Role::Owner);
    let state = before(&w);
    w.session
        .identity_role(
            &w.owner,
            &second_fp,
            RoleChange::To(Role::Writer),
            RotateOptions::default(),
        )
        .unwrap();
    let row = last_row(&w.session);
    let own = resign(&row, &second, |e| e.signer = second_fp.clone());
    assert_eq!(
        refused(&state, &own).reason,
        "an owner cannot lower or remove itself"
    );
    let lonely = resign(&row, &w.owner, |e| e.ops.truncate(1));
    assert_eq!(
        refused(&state, &lonely).reason,
        "lowering an owner needs one root.rotate, a set.rotate for every set, and nothing else"
    );
}

#[test]
fn reuse_of_ids_salts_and_hashes() {
    let mut w = world("reuse");
    let state = before(&w);
    let genesis_wrap = match &state.root.wraps[0] {
        Wrap::Recipient(r) => r.wrap_id,
        Wrap::Password(_) => unreachable!(),
    };
    w.session
        .set_grant(&w.owner, "b", &w.reader_fp.clone())
        .unwrap();
    let grant = last_row(&w.session);
    let reused = resign(&grant, &w.owner, |e| {
        if let Op::SetGrant { wrap, .. } = &mut e.ops[0] {
            wrap.wrap_id = genesis_wrap;
        }
    });
    assert_eq!(refused(&state, &reused).reason, "a wrap_id is reused");

    let state = before(&w);
    w.session
        .version_put(
            &w.writer,
            "a",
            "TOKEN",
            b"two",
            &envs_store::PutOptions::default(),
        )
        .unwrap();
    let put = last_row(&w.session);
    let first_hash = state.secrets.values().next().unwrap().versions[0].payload_hash;
    let same_hash = resign(&put, &w.writer, |e| {
        if let Op::VersionPut { payload_hash, .. } = &mut e.ops[0] {
            *payload_hash = first_hash;
        }
    });
    assert_eq!(
        refused(&state, &same_hash).reason,
        "payload_hash appeared in an earlier version.put"
    );
}

#[test]
fn recovery_salt_reuse() {
    let mut w = world("salt");
    let state = before(&w);
    w.session.recovery_add(&w.owner).unwrap();
    let row: LogRow = last_row(&w.session);
    let after = w.session.state().clone();
    // The same wrap again with a new id: only the salt is reused.
    let again = resign(&row, &w.owner, |e| {
        e.seq += 1;
        e.prev = after.head_hash();
        if let Op::RecoveryAdd(p) = &mut e.ops[0] {
            p.wrap_id[15] ^= 1;
        }
    });
    assert_eq!(
        refused(&after, &again).reason,
        "a password wrap salt is reused"
    );
    accepted(&state, &row);
}

#[test]
fn envelope_headers() {
    let mut w = world("headers");
    let state = before(&w);
    w.session.set_create(&w.owner, "c", &[]).unwrap();
    let row = last_row(&w.session);
    let epoch = resign(&row, &w.owner, |e| {
        if let Op::SetCreate { dek_under_root, .. } = &mut e.ops[0] {
            dek_under_root[8] = 2;
        }
    });
    assert_eq!(
        refused(&state, &epoch).reason,
        "an envelope header has the wrong key_epoch"
    );
    let short = resign(&row, &w.owner, |e| {
        if let Op::SetCreate { dek_under_root, .. } = &mut e.ops[0] {
            dek_under_root.pop();
        }
    });
    assert_eq!(
        refused(&state, &short).reason,
        "a key envelope is not 82 bytes"
    );

    let state = before(&w);
    let aliases = std::collections::BTreeMap::from([("current".to_owned(), 1u64)]);
    w.session
        .alias_set(&w.writer, "a", "TOKEN", &aliases)
        .unwrap();
    let alias = last_row(&w.session);
    let bad = resign(&alias, &w.writer, |e| {
        if let Op::AliasSet { sealed_aliases, .. } = &mut e.ops[0] {
            sealed_aliases[8] = 7;
        }
    });
    assert_eq!(
        refused(&state, &bad).reason,
        "an envelope header has the wrong key_epoch"
    );
}
