//! Review regressions for the writer: unreadable live secrets before a rotation (section
//! 7.3), names that must reproduce the `name_mac`, destroy by id, due destroys (section 10),
//! the root fallback of a bad set wrap, and passphrase wraps.

mod common;

use std::collections::BTreeMap;

use common::{World, add, append_raw, catalog_path, ident, last_row, world};
use envs_core::op::{Hash, Op, Role, RoleChange, State, Uuid, Wrap, decode_entry};
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::{self, SetEpoch, Use};
use envs_crypto::{Key32, envelope};
use envs_store::payload::{self, Payload};
use envs_store::{
    ReadError, RotateOptions, RotationReport, Selector, Session, StoreError, Unlock, ids,
};
use rusqlite::{Connection, params};
use zeroize::Zeroizing;

const NOW: &str = "2026-12-17T00:00:00.000Z";
const KEEP: RotateOptions = RotateOptions {
    destroy_unreadable: false,
};
const DESTROY: RotateOptions = RotateOptions {
    destroy_unreadable: true,
};

fn set_of(s: &Session, name: &str) -> Uuid {
    s.state().set_by_name(name).unwrap().id
}

fn secret_named(s: &Session, who: &Identity, set: &str, name: &str) -> Uuid {
    let set_id = s.state().set_by_name(set).unwrap().id;
    let keys = s.keys(Unlock::Identity(who)).unwrap();
    let state = s.state();
    let epoch = state.sets[&set_id].epoch();
    let dek = keys.dek(&set_id, epoch).unwrap();
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id: &set_id,
        epoch,
    };
    state
        .live_secret(&set_id, &v5::name_mac(&dek, at, name))
        .unwrap()
        .id
}

fn blob_of(s: &Session, secret: &Uuid, number: u64) -> Hash {
    s.state().secrets[secret]
        .version(number)
        .unwrap()
        .payload_hash
}

/// Overwrites a blob with zeros of the same length: present, but it no longer opens.
fn garble(w: &World, hash: &Hash) {
    Connection::open(catalog_path(w))
        .unwrap()
        .execute(
            "UPDATE blobs SET bytes = zeroblob(length(bytes)) WHERE hash = ?1",
            params![&hash[..]],
        )
        .unwrap();
}

fn put(s: &mut Session, who: &Identity, set: &str, name: &str) {
    s.version_put(who, set, name, b"v", &envs_store::PutOptions::default())
        .unwrap();
}

fn last_ops(s: &Session) -> Vec<Op> {
    decode_entry(&last_row(s).entry).unwrap().ops
}

fn reads(s: &Session, who: Unlock<'_>, set: &str, name: &str) -> Result<(), ReadError> {
    s.read(who, set, name, Selector::Number(1), NOW).map(|_| ())
}

/// A `version.put` whose `name_mac` is for `mac_name` but whose sealed payload says
/// `payload_name`, as a hostile writer of the set could append.
fn forged_put(
    s: &Session,
    who: &Identity,
    set: &str,
    mac_name: &str,
    payload_name: &str,
) -> (Op, (Hash, Vec<u8>)) {
    let state = s.state();
    let set_id = state.set_by_name(set).unwrap().id;
    let epoch = state.sets[&set_id].epoch();
    let keys = s.keys(Unlock::Identity(who)).unwrap();
    let dek = keys.dek(&set_id, epoch).unwrap();
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id: &set_id,
        epoch,
    };
    let name_mac = v5::name_mac(&dek, at, mac_name);
    let (secret_id, number) = match state.live_secret(&set_id, &name_mac) {
        Some(secret) => (secret.id, u64::try_from(secret.versions.len()).unwrap() + 1),
        None => (ids::uuid_v7().unwrap(), 1),
    };
    let content = payload::encode(&Payload {
        name: payload_name.to_owned(),
        value: Zeroizing::new(b"forged".to_vec()),
        labels: BTreeMap::new(),
        origin: None,
    });
    let padded = v5::pad(&content).unwrap();
    let key = v5::use_key(&dek, at, Use::Version);
    let sealed = envelope::seal(
        &key,
        epoch,
        &padded,
        &v5::version_context(at, &secret_id, number),
    )
    .unwrap();
    let hash = sha256(&sealed);
    let op = Op::VersionPut {
        set_id,
        secret_id,
        name_mac,
        number,
        epoch: u64::from(epoch),
        payload_hash: hash,
        payload_len: u64::try_from(sealed.len()).unwrap(),
        expires_at: None,
    };
    (op, (hash, sealed))
}

/// Appends a forged entry signed by `signer` of the world and reopens the session over it.
fn append_forged(
    w: &mut World,
    signer: fn(&World) -> &Identity,
    ops: Vec<Op>,
    blobs: &[(Hash, Vec<u8>)],
) {
    let path = catalog_path(w);
    append_raw(&path, w.session.state(), signer(w), ops, blobs);
    w.session = Session::open(&path, w.temp.trust("state"), None).unwrap();
}

fn the_writer(w: &World) -> &Identity {
    &w.writer
}

fn the_owner(w: &World) -> &Identity {
    &w.owner
}

#[test]
fn unreadable_secrets_are_destroyed_before_each_rotation() {
    let mut w = world("unreadable");
    let token = secret_named(&w.session, &w.owner, "a", "TOKEN");
    let hash = blob_of(&w.session, &token, 1);
    garble(&w, &hash);
    let report = w.session.set_rotate(&w.owner, "a", &[], DESTROY).unwrap();
    assert_eq!(report.destroyed, vec![(set_of(&w.session, "a"), token)]);
    assert!(!w.session.state().secrets[&token].is_live());
    assert!(w.session.catalog().blob(&hash).unwrap().is_none());
    assert!(matches!(
        last_ops(&w.session).as_slice(),
        [Op::VersionState { state: State::Destroyed, .. }, Op::SetRotate { renames, .. }]
            if renames.is_empty()
    ));

    // Removing a non-owner: the destroys come before identity.role in the same entry.
    put(&mut w.session, &w.writer, "a", "SECOND");
    let second = secret_named(&w.session, &w.owner, "a", "SECOND");
    garble(&w, &blob_of(&w.session, &second, 1));
    let writer_fp = w.writer_fp.clone();
    let report = w
        .session
        .identity_role(&w.owner, &writer_fp, RoleChange::Removed, DESTROY)
        .unwrap();
    assert_eq!(report.destroyed, vec![(set_of(&w.session, "a"), second)]);
    assert!(matches!(
        last_ops(&w.session).as_slice(),
        [
            Op::VersionState { .. },
            Op::IdentityRole { .. },
            Op::SetRotate { .. }
        ]
    ));

    // A root rotation destroys first too, and keeps what still reads.
    put(&mut w.session, &w.owner, "b", "THIRD");
    put(&mut w.session, &w.owner, "b", "KEEP");
    let third = secret_named(&w.session, &w.owner, "b", "THIRD");
    garble(&w, &blob_of(&w.session, &third, 1));
    let report = w.session.root_rotate(&w.owner, DESTROY).unwrap();
    assert_eq!(report.destroyed, vec![(set_of(&w.session, "b"), third)]);
    assert_eq!(report.dropped_password_wraps, 0);
    assert!(matches!(
        last_ops(&w.session).as_slice(),
        [
            Op::VersionState { .. },
            Op::RootRotate { .. },
            Op::SetRotate { .. },
            Op::SetRotate { .. }
        ]
    ));
    reads(&w.session, Unlock::Identity(&w.owner), "b", "KEEP").unwrap();
}

#[test]
fn owner_lowering_destroys_in_a_prior_entry() {
    let mut w = world("lowering");
    let second = ident();
    let second_fp = add(&mut w.session, &w.owner, &second, Role::Owner);
    let token = secret_named(&w.session, &w.owner, "a", "TOKEN");
    let hash = blob_of(&w.session, &token, 1);
    Connection::open(catalog_path(&w))
        .unwrap()
        .execute("DELETE FROM blobs WHERE hash = ?1", params![&hash[..]])
        .unwrap();
    let head = w.session.state().head_seq();
    let report = w
        .session
        .identity_role(&w.owner, &second_fp, RoleChange::To(Role::Writer), DESTROY)
        .unwrap();
    assert_eq!(report.destroyed, vec![(set_of(&w.session, "a"), token)]);
    assert_eq!(w.session.state().head_seq(), head + 2);
    let rows = w.session.catalog().rows().unwrap();
    let prior = decode_entry(&rows[usize::try_from(head).unwrap()].entry).unwrap();
    assert!(prior.ops.iter().all(|op| matches!(
        op,
        Op::VersionState {
            state: State::Destroyed,
            ..
        }
    )));
    assert!(matches!(
        last_ops(&w.session).as_slice(),
        [Op::IdentityRole { .. }, Op::RootRotate { .. }, ..]
    ));
}

#[test]
fn a_name_counts_only_when_it_reproduces_the_name_mac() {
    let mut w = world("names");
    let token = secret_named(&w.session, &w.owner, "a", "TOKEN");

    // A newer version whose payload names another secret neither blocks nor renames.
    let (op, blob) = forged_put(&w.session, &w.writer, "a", "TOKEN", "OTHER");
    append_forged(&mut w, the_writer, vec![op], &[blob]);
    let report = w.session.set_rotate(&w.owner, "a", &[], KEEP).unwrap();
    assert_eq!(report.destroyed.len(), 0);
    reads(&w.session, Unlock::Identity(&w.owner), "a", "TOKEN").unwrap();

    let (op, blob) = forged_put(&w.session, &w.writer, "a", "TOKEN", "RENAMED");
    append_forged(&mut w, the_writer, vec![op], &[blob]);
    w.session.set_rotate(&w.owner, "a", &[], KEEP).unwrap();
    reads(&w.session, Unlock::Identity(&w.owner), "a", "TOKEN").unwrap();
    assert_eq!(
        reads(&w.session, Unlock::Identity(&w.owner), "a", "RENAMED"),
        Err(ReadError::NoSuchSecret)
    );
    assert_eq!(secret_named(&w.session, &w.owner, "a", "TOKEN"), token);

    // A secret no version of which carries its own name is unreadable: the owner destroys
    // one by id, and the rotation destroys the other.
    let (op, blob) = forged_put(&w.session, &w.writer, "a", "GHOST", "SPIRIT");
    append_forged(&mut w, the_writer, vec![op], &[blob]);
    let ghost = secret_named(&w.session, &w.owner, "a", "GHOST");
    let set_a = w.session.state().set_by_name("a").unwrap().id;
    w.session
        .version_state_by_id(&w.owner, &set_a, &ghost, 1, State::Destroyed, None)
        .unwrap();
    assert!(!w.session.state().secrets[&ghost].is_live());
    let (op, blob) = forged_put(&w.session, &w.writer, "a", "PHANTOM", "SHADE");
    append_forged(&mut w, the_writer, vec![op], &[blob]);
    let phantom = secret_named(&w.session, &w.owner, "a", "PHANTOM");
    assert!(matches!(
        w.session.set_rotate(&w.owner, "a", &[], KEEP),
        Err(StoreError::Unreadable { secrets }) if secrets == vec![(set_a, phantom)]
    ));
    let report = w.session.set_rotate(&w.owner, "a", &[], DESTROY).unwrap();
    assert_eq!(report.destroyed, vec![(set_a, phantom)]);
    assert!(matches!(
        w.session
            .version_state_by_id(&w.reader, &set_a, &token, 1, State::Disabled, None),
        Err(StoreError::Authority(_))
    ));
}

#[test]
fn due_destroys_are_finalized_in_one_entry() {
    let mut w = world("due");
    put(&mut w.session, &w.writer, "a", "LATER");
    let token = secret_named(&w.session, &w.owner, "a", "TOKEN");
    let hash = blob_of(&w.session, &token, 1);
    w.session
        .version_state(
            &w.writer,
            "a",
            "TOKEN",
            1,
            State::DestroyScheduled,
            Some("2026-01-01T00:00:00.000Z"),
        )
        .unwrap();
    w.session
        .version_state(
            &w.writer,
            "a",
            "LATER",
            1,
            State::DestroyScheduled,
            Some("2030-01-01T00:00:00.000Z"),
        )
        .unwrap();
    assert!(matches!(
        w.session.finalize_due_destroys(&w.reader, NOW),
        Err(StoreError::Authority(_))
    ));
    assert!(matches!(
        w.session.finalize_due_destroys(&w.writer, "yesterday"),
        Err(StoreError::Input(_))
    ));
    let done = w.session.finalize_due_destroys(&w.writer, NOW).unwrap();
    assert_eq!(done, vec![(token, 1)]);
    assert!(matches!(
        last_ops(&w.session).as_slice(),
        [Op::VersionState {
            state: State::Destroyed,
            ..
        }]
    ));
    assert!(w.session.catalog().blob(&hash).unwrap().is_none());
    let head = w.session.state().head_seq();
    let again = w.session.finalize_due_destroys(&w.writer, NOW).unwrap();
    assert_eq!(again.len(), 0);
    assert_eq!(w.session.state().head_seq(), head);
}

#[test]
fn a_bad_set_wrap_falls_back_to_the_root_key() {
    let mut w = world("fallback");
    let second = ident();
    let second_fp = add(&mut w.session, &w.owner, &second, Role::Owner);
    let state = w.session.state();
    let keys = w.session.keys(Unlock::Identity(&w.owner)).unwrap();
    let rk = keys.root().unwrap();
    let set_id = ids::uuid_v7().unwrap();
    let at = SetEpoch {
        catalog_id: &state.catalog_id,
        set_id: &set_id,
        epoch: 1,
    };
    let dek = Key32::random().unwrap();
    let root_epoch = state.root.epoch;
    let dek_under_root = envelope::seal(
        rk,
        root_epoch,
        dek.expose(),
        &v5::set_dek_context(at, root_epoch),
    )
    .unwrap();
    let wrap = envs_core::op::RecipientWrap {
        wrap_id: ids::uuid_v7().unwrap(),
        target: envs_store::replay::set_target(&set_id, 1),
        holder: second_fp,
        wrapped: [7; 80],
    };
    let op = Op::SetCreate {
        set_id,
        name: "forged".to_owned(),
        dek_under_root,
        dek_commit: v5::dek_commit(&dek, at),
        wraps: vec![Wrap::Recipient(wrap)],
    };
    drop(keys);
    append_forged(&mut w, the_owner, vec![op], &[]);
    put(&mut w.session, &w.owner, "forged", "KEEP");
    reads(&w.session, Unlock::Identity(&second), "forged", "KEEP").unwrap();
}

#[test]
fn passphrase_wraps_are_normalised_refused_when_reused_and_counted_when_dropped() {
    let mut w = world("passphrase");
    let composed = "correct horse battery \u{e9}t\u{e9}";
    let decomposed = "correct horse battery e\u{301}te\u{301}";
    w.session.passphrase_add(&w.owner, composed).unwrap();
    reads(&w.session, Unlock::Passphrase(composed), "a", "TOKEN").unwrap();
    let head = w.session.state().head_seq();
    assert!(matches!(
        w.session.passphrase_add(&w.owner, composed),
        Err(StoreError::Input(_))
    ));
    assert!(w.session.passphrase_add(&w.owner, "too short").is_err());
    assert!(matches!(
        w.session.passphrase_add(&w.owner, decomposed),
        Err(StoreError::Input(_))
    ));
    assert_eq!(w.session.state().head_seq(), head);
    reads(&w.session, Unlock::Passphrase(decomposed), "a", "TOKEN").unwrap();
    assert_eq!(
        reads(
            &w.session,
            Unlock::Passphrase("wrong horse battery staple"),
            "a",
            "TOKEN"
        ),
        Err(ReadError::NoAccess)
    );
    assert!(!format!("{:?}", Unlock::Passphrase(composed)).contains("horse"));
    assert!(!format!("{:?}", Unlock::RecoveryCode("ABCD-EFGH")).contains("ABCD"));
    let report = w.session.root_rotate(&w.owner, KEEP).unwrap();
    assert_eq!(report.dropped_password_wraps, 1);
}

#[test]
fn a_store_failure_aborts_the_rotation_and_destroys_nothing() {
    let mut w = world("busy");
    let token = secret_named(&w.session, &w.owner, "a", "TOKEN");
    let set_a = set_of(&w.session, "a");
    let head = w.session.state().head_seq();
    w.session
        .catalog()
        .set_busy_timeout(std::time::Duration::from_millis(50))
        .unwrap();
    let locker = Connection::open(catalog_path(&w)).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    assert!(matches!(
        w.session
            .rotation_plan(Unlock::Identity(&w.owner), &[set_a]),
        Err(StoreError::Sqlite(_))
    ));
    assert!(matches!(
        w.session.set_rotate(&w.owner, "a", &[], DESTROY),
        Err(StoreError::Sqlite(_))
    ));
    assert!(matches!(
        w.session.root_rotate(&w.owner, DESTROY),
        Err(StoreError::Sqlite(_))
    ));
    locker.execute_batch("ROLLBACK").unwrap();
    assert_eq!(w.session.state().head_seq(), head);
    assert!(w.session.state().secrets[&token].is_live());
    reads(&w.session, Unlock::Identity(&w.owner), "a", "TOKEN").unwrap();
    assert_eq!(
        w.session
            .rotation_plan(Unlock::Identity(&w.owner), &[set_a])
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn unreadable_secrets_refuse_rotation_by_default_and_are_planned() {
    let mut w = world("refuse");
    let second = ident();
    let second_fp = add(&mut w.session, &w.owner, &second, Role::Owner);
    let token = secret_named(&w.session, &w.owner, "a", "TOKEN");
    let set_a = set_of(&w.session, "a");
    let hash = blob_of(&w.session, &token, 1);
    let original = w.session.catalog().blob(&hash).unwrap().unwrap();
    garble(&w, &hash);
    let head = w.session.state().head_seq();
    let every: Vec<Uuid> = w.session.state().sets.keys().copied().collect();
    let unreadable = vec![(set_a, token)];
    assert_eq!(
        w.session
            .rotation_plan(Unlock::Identity(&w.owner), &every)
            .unwrap(),
        unreadable
    );
    let refused = |r: Result<RotationReport, StoreError>| matches!(r, Err(StoreError::Unreadable { secrets }) if secrets == unreadable);
    assert!(refused(w.session.set_rotate(&w.owner, "a", &[], KEEP)));
    assert!(refused(w.session.root_rotate(&w.owner, KEEP)));
    let writer_fp = w.writer_fp.clone();
    assert!(refused(w.session.identity_role(
        &w.owner,
        &writer_fp,
        RoleChange::Removed,
        KEEP
    )));
    assert!(refused(w.session.identity_role(
        &w.owner,
        &second_fp,
        RoleChange::To(Role::Writer),
        KEEP
    )));
    assert_eq!(w.session.state().head_seq(), head);

    // Restoring the blob from a backup is the path section 7.3 prefers.
    Connection::open(catalog_path(&w))
        .unwrap()
        .execute(
            "UPDATE blobs SET bytes = ?1 WHERE hash = ?2",
            params![&original, &hash[..]],
        )
        .unwrap();
    assert_eq!(
        w.session
            .rotation_plan(Unlock::Identity(&w.owner), &every)
            .unwrap()
            .len(),
        0
    );
    let report = w.session.root_rotate(&w.owner, KEEP).unwrap();
    assert_eq!(report.destroyed.len(), 0);
    reads(&w.session, Unlock::Identity(&w.owner), "a", "TOKEN").unwrap();
}

#[cfg(unix)]
#[test]
fn a_lowering_stopped_after_its_destroy_entry_reports_what_it_destroyed() {
    use std::os::unix::fs::PermissionsExt;
    let mut w = world("partial");
    let second = ident();
    let second_fp = add(&mut w.session, &w.owner, &second, Role::Owner);
    let token = secret_named(&w.session, &w.owner, "a", "TOKEN");
    let set_a = set_of(&w.session, "a");
    let hash = blob_of(&w.session, &token, 1);
    Connection::open(catalog_path(&w))
        .unwrap()
        .execute("DELETE FROM blobs WHERE hash = ?1", params![&hash[..]])
        .unwrap();
    let record = std::fs::read_dir(w.temp.path("state"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "trust"))
        .unwrap();
    let mode = |m: u32| std::fs::set_permissions(&record, std::fs::Permissions::from_mode(m));

    // The destroy entry lands, then the trust record refuses to move: the lowering stops.
    mode(0o644).unwrap();
    let head = w.session.state().head_seq();
    match w
        .session
        .identity_role(&w.owner, &second_fp, RoleChange::To(Role::Writer), DESTROY)
    {
        Err(StoreError::PartiallyApplied { report, cause }) => {
            assert_eq!(report.destroyed, vec![(set_a, token)]);
            assert!(matches!(
                *cause,
                StoreError::CommittedTrustNotAdvanced { seq, ref cause }
                    if seq == head + 1 && matches!(**cause, StoreError::TrustRecord(_))
            ));
        }
        other => panic!("expected a partial lowering, got {other:?}"),
    }
    assert_eq!(w.session.state().head_seq(), head + 1);
    assert!(!w.session.state().secrets[&token].is_live());
    assert_eq!(w.session.state().role_of(&second_fp), Some(Role::Owner));

    mode(0o600).unwrap();
    let report = w
        .session
        .identity_role(&w.owner, &second_fp, RoleChange::To(Role::Writer), KEEP)
        .unwrap();
    assert_eq!(report.destroyed.len(), 0);
    assert_eq!(w.session.state().role_of(&second_fp), Some(Role::Writer));
}
