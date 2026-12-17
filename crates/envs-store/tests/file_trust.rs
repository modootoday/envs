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

#[cfg(unix)]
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
    let clean = std::fs::read(&path).unwrap();
    for (b18, b19) in [(2, 2), (1, 2), (2, 1)] {
        let mut bytes = clean.clone();
        bytes[18] = b18;
        bytes[19] = b19;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            Catalog::open(&path),
            Err(StoreError::File("the file header selects WAL"))
        ));
    }
}

#[test]
fn a_row_below_seq_1_or_a_missing_genesis_is_refused() {
    let w = world("seqzero");
    let path = catalog_path(&w);
    drop(w.session);
    let copy = w.temp.path("copy.db");
    std::fs::copy(&path, &copy).unwrap();
    raw(&copy)
        .execute(
            "INSERT INTO log (seq, entry, sig) VALUES (0, x'00', zeroblob(64))",
            [],
        )
        .unwrap();
    assert!(matches!(
        Catalog::open(&copy),
        Err(StoreError::File("log.seq is not positive"))
    ));

    // At a path a trust record has seen with entries, the same row is tampering.
    let zero = "INSERT INTO log (seq, entry, sig) VALUES (0, x'00', zeroblob(64))";
    raw(&path).execute(zero, []).unwrap();
    assert!(matches!(
        Session::open(&path, w.temp.trust("state"), None),
        Err(StoreError::Tampered(e)) if e.seq == 1
    ));
    assert!(matches!(
        Session::open(&path, w.temp.trust("fresh"), None),
        Err(StoreError::File("log.seq is not positive"))
    ));
    raw(&path)
        .execute("DELETE FROM log WHERE seq = 0", [])
        .unwrap();
    raw(&path)
        .execute("DELETE FROM log WHERE seq = 1", [])
        .unwrap();
    assert!(matches!(
        Session::open(&path, w.temp.trust("state"), None),
        Err(StoreError::Tampered(e)) if e.seq == 1
    ));
    assert!(matches!(
        Session::open(&path, w.temp.trust("fresh"), None),
        Err(StoreError::Replay(e)) if e.seq == 1
    ));
}

#[test]
fn a_writer_whose_log_moved_gets_a_conflict() {
    let mut w = world("moved");
    let path = catalog_path(&w);
    let mut other = Session::open(&path, w.temp.trust("state"), None).unwrap();
    other.set_create(&w.owner, "c", &[]).unwrap();
    assert!(matches!(
        w.session.set_create(&w.owner, "d", &[]),
        Err(StoreError::Conflict)
    ));
    let s = Session::open(&path, w.temp.trust("state"), None).unwrap();
    assert!(s.state().set_by_name("c").is_some());
}

#[test]
fn an_append_whose_trust_record_cannot_advance_is_reported_as_appended() {
    let mut w = world("notadvanced");
    let path = catalog_path(&w);
    let genesis = w.session.state().genesis_hash;
    let head = w.session.state().head_seq();
    w.temp.trust("state").reset(&genesis, 2, &[9; 32]).unwrap();
    match w.session.set_create(&w.owner, "c", &[]) {
        Err(StoreError::CommittedTrustNotAdvanced { seq, cause }) => {
            assert_eq!(seq, head + 1);
            assert!(matches!(*cause, StoreError::Fork { seq: 2 }));
        }
        other => panic!("expected an appended entry, got {other:?}"),
    }
    assert_eq!(w.session.state().head_seq(), head + 1);
    let fresh = w.temp.trust("fresh");
    fresh.trust(&genesis, None).unwrap();
    let s = Session::open(&path, fresh, None).unwrap();
    assert!(s.state().set_by_name("c").is_some());
}

#[test]
fn truncation_never_erases_a_concurrent_append() {
    let temp = Temp::new("truncrace");
    let owner = ident();
    let path = temp.path("c.db");
    let mut s = Session::create(&path, &owner, "o", temp.trust("state")).unwrap();
    s.set_create(&owner, "a", &[]).unwrap();
    drop(s);
    let other = temp.trust("other");
    let genesis = Catalog::open(&path)
        .and_then(|c| envs_store::replay(c.catalog_id(), &c.rows()?).map_err(StoreError::Replay))
        .unwrap()
        .genesis_hash;
    other.trust(&genesis, None).unwrap();
    let mut ahead = Session::open(&path, other, None).unwrap();
    ahead.set_create(&owner, "b", &[]).unwrap();
    drop(ahead);
    raw(&path)
        .execute("UPDATE log SET sig = zeroblob(64) WHERE seq = 3", [])
        .unwrap();
    let mut slow = Session::open_accepting_truncation(&path, temp.trust("state"), None, 3).unwrap();
    let third = temp.trust("third");
    third.trust(&genesis, None).unwrap();
    let mut fast = Session::open_accepting_truncation(&path, third, None, 3).unwrap();
    fast.set_create(&owner, "fast", &[]).unwrap();
    assert!(matches!(
        slow.set_create(&owner, "slow", &[]),
        Err(StoreError::Conflict)
    ));
    let s = Session::open(&path, temp.trust("third"), None).unwrap();
    assert!(s.state().set_by_name("fast").is_some());
    assert!(s.state().set_by_name("slow").is_none());
}

#[cfg(unix)]
#[test]
fn trust_records_are_private_locked_and_never_move_backward() {
    use std::os::unix::fs::PermissionsExt;
    let w = world("trustlock");
    let genesis = w.session.state().genesis_hash;
    let head = w.session.state().head_seq();
    let hashes = w.session.state().hashes.clone();
    let store = w.temp.trust("state");
    let at = |seq: u64| hashes.get(usize::try_from(seq).ok()? - 1).copied();
    let chain = hashes.as_slice();
    let last =
        |store: &envs_store::TrustStore| store.load(&genesis).unwrap().unwrap().last.unwrap();
    store
        .advance(&genesis, (head - 1, at(head - 1).unwrap()), chain)
        .unwrap();
    assert_eq!(last(&store).0, head);
    store
        .reset(&genesis, head - 1, &at(head - 1).unwrap())
        .unwrap();
    store
        .advance(&genesis, (head, at(head).unwrap()), chain)
        .unwrap();
    assert_eq!(last(&store), (head, at(head).unwrap()));
    store.reset(&genesis, 2, &[9; 32]).unwrap();
    assert!(matches!(
        store.advance(&genesis, (head, at(head).unwrap()), chain),
        Err(StoreError::Fork { seq: 2 })
    ));
    let leftovers = std::fs::read_dir(w.temp.path("state"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_none_or(|e| e != "trust" && e != "lock"))
        .count();
    assert_eq!(leftovers, 0);

    let record = std::fs::read_dir(w.temp.path("state"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "trust"))
        .unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        store.load(&genesis),
        Err(StoreError::TrustRecord(_))
    ));
    let open_dir = w.temp.path("open");
    std::fs::create_dir(&open_dir).unwrap();
    std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        envs_store::TrustStore::new(&open_dir),
        Err(StoreError::TrustRecord(_))
    ));
    let fresh_dir = w.temp.path("made");
    envs_store::TrustStore::new(&fresh_dir).unwrap();
    let bits = std::fs::metadata(&fresh_dir).unwrap().permissions().mode();
    assert_eq!(bits & 0o777, 0o700);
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
