//! Section 8 file checks and section 9 trust: schema, WAL, blobs, rollback, fork,
//! replacement, tampering and accepted truncation.

mod common;

use common::{Temp, catalog_path, ident, world};
use envs_store::{Catalog, ReadError, Selector, Session, StoreError, Unlock};
use rusqlite::{Connection, params};

const NOW: &str = "2026-12-17T00:00:00.000Z";

fn raw(path: &std::path::Path) -> Connection {
    Connection::open(path).unwrap()
}

#[test]
fn created_file_has_the_exact_schema_and_mode() {
    use std::os::unix::fs::PermissionsExt;
    let w = world("schema");
    let path = catalog_path(&w);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    Catalog::open(&path).unwrap();
}

#[test]
fn extra_schema_row_is_refused() {
    let w = world("extra");
    let path = catalog_path(&w);
    drop(w.session);
    raw(&path)
        .execute("CREATE INDEX log_entry ON log (entry)", [])
        .unwrap();
    assert!(matches!(Catalog::open(&path), Err(StoreError::File(_))));
}

#[test]
fn wal_header_is_refused() {
    let w = world("wal");
    let path = catalog_path(&w);
    drop(w.session);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[18] = 2;
    bytes[19] = 2;
    std::fs::write(&path, bytes).unwrap();
    assert!(matches!(
        Catalog::open(&path),
        Err(StoreError::File("the file header selects WAL"))
    ));
}

#[test]
fn bad_rows_are_refused() {
    let w = world("rows");
    let path = catalog_path(&w);
    drop(w.session);
    raw(&path)
        .execute("UPDATE log SET sig = x'00' WHERE seq = 2", [])
        .unwrap();
    assert!(matches!(
        Catalog::open(&path),
        Err(StoreError::File("log.sig is not 64 bytes"))
    ));
}

#[test]
fn tampered_blob_is_a_read_failure_only() {
    let w = world("blob");
    let path = catalog_path(&w);
    let hash = w.session.state().secrets.values().next().unwrap().versions[0].payload_hash;
    let writer = w.writer;
    drop(w.session);
    raw(&path)
        .execute(
            "UPDATE blobs SET bytes = zeroblob(length(bytes)) WHERE hash = ?1",
            params![&hash[..]],
        )
        .unwrap();
    let s = Session::open(&path, w.temp.trust("state"), None).unwrap();
    assert_eq!(
        s.read(
            Unlock::Identity(&writer),
            "a",
            "TOKEN",
            Selector::Number(1),
            NOW
        )
        .map(|_| ()),
        Err(ReadError::BlobMismatch)
    );
    raw(&path)
        .execute("DELETE FROM blobs WHERE hash = ?1", params![&hash[..]])
        .unwrap();
    let s = Session::open(&path, w.temp.trust("state"), None).unwrap();
    assert_eq!(s.missing_blobs().unwrap(), vec![hash]);
    assert_eq!(
        s.read(
            Unlock::Identity(&writer),
            "a",
            "TOKEN",
            Selector::Number(1),
            NOW
        )
        .map(|_| ()),
        Err(ReadError::BlobMissing)
    );
}

#[test]
fn rollback_and_fork_are_detected() {
    let mut w = world("rollback");
    let path = catalog_path(&w);
    let copy = w.temp.path("old.db");
    std::fs::copy(&path, &copy).unwrap();
    w.session.set_create(&w.owner, "c", &[]).unwrap();
    drop(w.session);

    // The older copy at the known path is a rollback.
    std::fs::copy(&copy, &path).unwrap();
    assert!(matches!(
        Session::open(&path, w.temp.trust("state"), None),
        Err(StoreError::Rollback { .. })
    ));

    // A different entry at the trusted sequence is a fork; a second reader trusts it.
    let other = w.temp.trust("other");
    let genesis = Catalog::open(&path)
        .and_then(|c| envs_store::replay(c.catalog_id(), &c.rows()?).map_err(StoreError::Replay))
        .unwrap()
        .genesis_hash;
    other.trust(&genesis, None).unwrap();
    let mut forked = Session::open(&path, other, None).unwrap();
    forked.set_create(&w.owner, "d", &[]).unwrap();
    drop(forked);
    assert!(matches!(
        Session::open(&path, w.temp.trust("state"), None),
        Err(StoreError::Fork { .. })
    ));

    // Only the explicit reset gets past it, naming the entry to trust.
    let state = w.temp.trust("state");
    let catalog = Catalog::open(&path).unwrap();
    let replayed = envs_store::replay(catalog.catalog_id(), &catalog.rows().unwrap()).unwrap();
    state
        .reset(&genesis, replayed.head_seq(), &replayed.head_hash())
        .unwrap();
    Session::open(&path, state, None).unwrap();
}

#[test]
fn replacement_and_untrusted() {
    let w = world("replace");
    let path = catalog_path(&w);
    let genesis = w.session.state().genesis_hash;
    drop(w.session);
    std::fs::remove_file(&path).unwrap();
    let stranger = ident();
    let attacker = w.temp.trust("attacker");
    drop(Session::create(&path, &stranger, "x", attacker).unwrap());
    match Session::open(&path, w.temp.trust("state"), None) {
        Err(StoreError::Replaced { expected, .. }) => assert_eq!(expected, genesis),
        other => panic!("expected a replacement, got {other:?}"),
    }
    match Session::open(&path, w.temp.trust("fresh"), Some(&genesis)) {
        Err(StoreError::Replaced { expected, .. }) => assert_eq!(expected, genesis),
        other => panic!("expected a replacement, got {other:?}"),
    }
    assert!(matches!(
        Session::open(&path, w.temp.trust("fresh"), None),
        Err(StoreError::NotTrusted { .. })
    ));
}

#[test]
fn tampering_below_last_and_accepted_truncation() {
    let w = world("tamper");
    let path = catalog_path(&w);
    let head = w.session.state().head_seq();
    drop(w.session);
    raw(&path)
        .execute(
            "UPDATE log SET sig = zeroblob(64) WHERE seq = ?1",
            params![i64::try_from(head).unwrap()],
        )
        .unwrap();
    assert!(matches!(
        Session::open(&path, w.temp.trust("state"), None),
        Err(StoreError::Tampered(e)) if e.seq == head
    ));

    // Above last.seq the same failure may be accepted as a truncation explicitly.
    let temp = Temp::new("truncate");
    let owner = ident();
    let tpath = temp.path("c.db");
    let mut s = Session::create(&tpath, &owner, "o", temp.trust("state")).unwrap();
    s.set_create(&owner, "a", &[]).unwrap();
    drop(s);
    let other = temp.trust("other");
    let genesis = Catalog::open(&tpath)
        .and_then(|c| envs_store::replay(c.catalog_id(), &c.rows()?).map_err(StoreError::Replay))
        .unwrap()
        .genesis_hash;
    other.trust(&genesis, None).unwrap();
    let mut ahead = Session::open(&tpath, other, None).unwrap();
    ahead.set_create(&owner, "b", &[]).unwrap();
    drop(ahead);
    raw(&tpath)
        .execute("UPDATE log SET sig = zeroblob(64) WHERE seq = 3", [])
        .unwrap();
    assert!(matches!(
        Session::open(&tpath, temp.trust("state"), None),
        Err(StoreError::Replay(e)) if e.seq == 3
    ));
    let mut s = Session::open_accepting_truncation(&tpath, temp.trust("state"), None, 3).unwrap();
    s.set_create(&owner, "c", &[]).unwrap();
    drop(s);
    let s = Session::open(&tpath, temp.trust("state"), None).unwrap();
    assert_eq!(s.state().head_seq(), 3);
    assert!(s.state().set_by_name("c").is_some());
    assert!(s.state().set_by_name("b").is_none());
    drop(w.temp);
}
