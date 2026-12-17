//! End-to-end: every writer operation, and reads as owner, writer, reader and recovery code.

mod common;

use std::collections::BTreeMap;

use common::{Temp, add, ident};
use envs_core::op::{Role, RoleChange, State};
use envs_crypto::identity::Identity;
use envs_store::{ReadError, RotateOptions, Selector, Session, StoreError, Unlock};

const NOW: &str = "2026-12-17T00:00:00.000Z";

fn value(s: &Session, who: Unlock<'_>, selector: Selector) -> Result<Vec<u8>, ReadError> {
    s.read(who, "prod", "DB_URL", selector, NOW)
        .map(|secret| secret.payload.value.to_vec())
}

#[test]
fn full_lifecycle() {
    let temp = Temp::new("flow");
    let path = temp.path("catalog.db");
    let owner = ident();
    let writer = ident();
    let reader = ident();
    let second = ident();
    let mut s = Session::create(&path, &owner, "owner", temp.trust("state")).unwrap();
    let writer_fp = add(&mut s, &owner, &writer, Role::Writer);
    let reader_fp = add(&mut s, &owner, &reader, Role::Reader);
    let second_fp = add(&mut s, &owner, &second, Role::Owner);
    s.set_create(&owner, "prod", &[&writer_fp]).unwrap();
    s.set_create(&owner, "dev", &[]).unwrap();
    s.set_grant(&owner, "prod", &reader_fp).unwrap();

    seed_values(&mut s, &owner, &writer, &reader, &second);

    // A plain rotation keeps every holder; aliases sealed at epoch 1 open through the chain.
    s.set_rotate(&owner, "prod", &[], RotateOptions::default())
        .unwrap();
    assert_eq!(
        value(&s, Unlock::Identity(&reader), Selector::Current).unwrap(),
        b"v2"
    );

    // Revoking the reader from the set.
    s.set_rotate(&owner, "prod", &[&reader_fp], RotateOptions::default())
        .unwrap();
    assert_eq!(
        value(&s, Unlock::Identity(&reader), Selector::Current),
        Err(ReadError::NoAccess)
    );
    assert_eq!(
        value(&s, Unlock::Identity(&writer), Selector::Number(1)).unwrap(),
        b"v1"
    );

    // Removing the writer rotates every set it holds.
    s.identity_role(
        &owner,
        &writer_fp,
        RoleChange::Removed,
        RotateOptions::default(),
    )
    .unwrap();
    assert_eq!(
        value(&s, Unlock::Identity(&writer), Selector::Current),
        Err(ReadError::NoAccess)
    );
    assert!(matches!(
        s.version_put(
            &writer,
            "prod",
            "DB_URL",
            b"x",
            &envs_store::PutOptions::default()
        ),
        Err(StoreError::Authority(_))
    ));

    // Lowering the second owner rotates the root and every set.
    let root_epoch = s.state().root.epoch;
    s.identity_role(
        &owner,
        &second_fp,
        RoleChange::To(Role::Writer),
        RotateOptions::default(),
    )
    .unwrap();
    assert_eq!(s.state().root.epoch, root_epoch + 1);
    assert!(matches!(
        s.set_create(&second, "nope", &[]),
        Err(StoreError::Authority(_))
    ));
    assert!(matches!(
        s.identity_role(
            &owner,
            &owner.fingerprint(),
            RoleChange::Removed,
            RotateOptions::default()
        ),
        Err(StoreError::Authority(_))
    ));

    s.root_rotate(&owner, RotateOptions::default()).unwrap();
    assert_eq!(
        value(&s, Unlock::Identity(&owner), Selector::Current).unwrap(),
        b"v2"
    );

    let code = s.recovery_add(&owner).unwrap();
    assert_eq!(
        value(&s, Unlock::RecoveryCode(&code), Selector::Current).unwrap(),
        b"v2"
    );

    states_and_destroy(&mut s, &owner);
    assert_eq!(s.missing_blobs().unwrap().len(), 0);
    assert_eq!(s.unreferenced_blobs().unwrap().len(), 0);

    // Reopening replays the whole log and moves the trust record forward.
    let head = s.state().head_seq();
    drop(s);
    let s = Session::open(&path, temp.trust("state"), None).unwrap();
    assert_eq!(s.state().head_seq(), head);
    let record = temp
        .trust("state")
        .load(&s.state().genesis_hash)
        .unwrap()
        .unwrap();
    assert_eq!(record.last, Some((head, s.state().head_hash())));
}

#[test]
fn expiry_needs_a_number() {
    let temp = Temp::new("expiry");
    let owner = ident();
    let mut s = Session::create(&temp.path("c.db"), &owner, "o", temp.trust("state")).unwrap();
    s.set_create(&owner, "prod", &[]).unwrap();
    let options = envs_store::PutOptions {
        expires_at: Some("2026-01-01T00:00:00.000Z".into()),
        labels: BTreeMap::from([("team".into(), "core".into())]),
        origin: None,
    };
    s.version_put(&owner, "prod", "DB_URL", b"old", &options)
        .unwrap();
    let current = BTreeMap::from([("current".to_owned(), 1u64)]);
    assert_eq!(
        value(&s, Unlock::Identity(&owner), Selector::Current),
        Err(ReadError::NoDefault)
    );
    s.alias_set(&owner, "prod", "DB_URL", &current).unwrap();
    assert_eq!(
        value(&s, Unlock::Identity(&owner), Selector::Current),
        Err(ReadError::Expired)
    );
    let secret = s
        .read(
            Unlock::Identity(&owner),
            "prod",
            "DB_URL",
            Selector::Number(1),
            NOW,
        )
        .unwrap();
    assert_eq!(
        secret.payload.labels.get("team").map(String::as_str),
        Some("core")
    );
    assert_eq!(
        value(&s, Unlock::Identity(&owner), Selector::Number(9)),
        Err(ReadError::NoSuchVersion)
    );
    assert_eq!(
        s.read(
            Unlock::Identity(&owner),
            "prod",
            "OTHER",
            Selector::Current,
            NOW
        )
        .map(|_| ()),
        Err(ReadError::NoSuchSecret)
    );
}

fn seed_values(
    s: &mut Session,
    owner: &Identity,
    writer: &Identity,
    reader: &Identity,
    second: &Identity,
) {
    assert_eq!(
        s.version_put(
            writer,
            "prod",
            "DB_URL",
            b"v1",
            &envs_store::PutOptions::default()
        )
        .unwrap(),
        1
    );
    assert_eq!(
        s.version_put(
            owner,
            "prod",
            "DB_URL",
            b"v2",
            &envs_store::PutOptions::default()
        )
        .unwrap(),
        2
    );
    assert!(matches!(
        s.version_put(
            writer,
            "dev",
            "X",
            b"no",
            &envs_store::PutOptions::default()
        ),
        Err(StoreError::Authority(_))
    ));
    let current = BTreeMap::from([("current".to_owned(), 2u64)]);
    s.alias_set(writer, "prod", "DB_URL", &current).unwrap();

    for who in [owner, writer, reader, second] {
        assert_eq!(
            value(s, Unlock::Identity(who), Selector::Current).unwrap(),
            b"v2"
        );
        assert_eq!(
            value(s, Unlock::Identity(who), Selector::Number(1)).unwrap(),
            b"v1"
        );
    }
}

fn states_and_destroy(s: &mut Session, owner: &Identity) {
    // Disabled versions are read only by number; destroying deletes the blob.
    s.version_state(owner, "prod", "DB_URL", 2, State::Disabled, None)
        .unwrap();
    assert_eq!(
        value(s, Unlock::Identity(owner), Selector::Current),
        Err(ReadError::Disabled)
    );
    assert_eq!(
        value(s, Unlock::Identity(owner), Selector::Number(2)).unwrap(),
        b"v2"
    );
    s.version_state(owner, "prod", "DB_URL", 2, State::Enabled, None)
        .unwrap();
    let hash = s.state().secrets.values().next().unwrap().versions[0].payload_hash;
    s.version_state(owner, "prod", "DB_URL", 1, State::Destroyed, None)
        .unwrap();
    assert!(s.catalog().blob(&hash).unwrap().is_none());
    assert_eq!(
        value(s, Unlock::Identity(owner), Selector::Number(1)),
        Err(ReadError::Destroyed)
    );
    s.version_state(
        owner,
        "prod",
        "DB_URL",
        2,
        State::DestroyScheduled,
        Some("2026-12-01T00:00:00.000Z"),
    )
    .unwrap();
    assert_eq!(
        value(s, Unlock::Identity(owner), Selector::Current),
        Err(ReadError::Destroyed)
    );
}
