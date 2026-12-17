//! Shared fixtures: unique temporary directories, identities and entry tampering.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use envs_core::op::{Entry, Hash, Op, Role, decode_entry, encode_entry};
use envs_crypto::identity::Identity;
use envs_crypto::v5::entry_message;
use envs_store::{CatalogState, LogRow, ReplayError, Session, TrustStore, replay};

pub struct Temp {
    pub dir: PathBuf,
}

impl Temp {
    pub fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("envs-store-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn trust(&self, name: &str) -> TrustStore {
        TrustStore::new(&self.path(name)).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn ident() -> Identity {
    Identity::generate().unwrap()
}

pub fn add(s: &mut Session, owner: &Identity, who: &Identity, role: Role) -> String {
    s.identity_add(
        owner,
        &who.x25519_public(),
        &who.ed25519_public(),
        role,
        "test",
    )
    .unwrap()
}

pub fn last_row(s: &Session) -> LogRow {
    s.catalog().rows().unwrap().pop().unwrap()
}

/// Re-signs a row after `change` edits its entry.
pub fn resign(row: &LogRow, signer: &Identity, change: impl FnOnce(&mut Entry)) -> LogRow {
    let mut entry = decode_entry(&row.entry).unwrap();
    change(&mut entry);
    let bytes = encode_entry(&entry);
    let sig = signer.sign(&entry_message(&bytes));
    LogRow {
        seq: entry.seq,
        entry: bytes,
        sig,
    }
}

/// Applies `row` to a copy of `before` and returns the replay failure it must cause.
pub fn refused(before: &CatalogState, row: &LogRow) -> ReplayError {
    let mut state = before.clone();
    match replay::apply(&mut state, row) {
        Ok(()) => panic!("the tampered entry was accepted"),
        Err(e) => e,
    }
}

pub fn accepted(before: &CatalogState, row: &LogRow) {
    let mut state = before.clone();
    replay::apply(&mut state, row).unwrap();
}

/// Owner, writer and reader; set "a" held by writer and reader, set "b" held by owners only;
/// one secret in "a".
pub struct World {
    pub temp: Temp,
    pub session: Session,
    pub owner: Identity,
    pub writer: Identity,
    pub reader: Identity,
    pub writer_fp: String,
    pub reader_fp: String,
}

pub fn world(tag: &str) -> World {
    let temp = Temp::new(tag);
    let owner = ident();
    let writer = ident();
    let reader = ident();
    let mut session =
        Session::create(&temp.path("c.db"), &owner, "owner", temp.trust("state")).unwrap();
    let writer_fp = add(&mut session, &owner, &writer, Role::Writer);
    let reader_fp = add(&mut session, &owner, &reader, Role::Reader);
    session
        .set_create(&owner, "a", &[&writer_fp, &reader_fp])
        .unwrap();
    session.set_create(&owner, "b", &[]).unwrap();
    session
        .version_put(
            &writer,
            "a",
            "TOKEN",
            b"one",
            &envs_store::PutOptions::default(),
        )
        .unwrap();
    World {
        temp,
        session,
        owner,
        writer,
        reader,
        writer_fp,
        reader_fp,
    }
}

/// Signs `ops` as the next entry after `state` and stores it with `blobs` straight into the
/// file, bypassing the writer: what a hostile or buggy member of the catalog could append.
pub fn append_raw(
    path: &Path,
    state: &CatalogState,
    signer: &Identity,
    ops: Vec<Op>,
    blobs: &[(Hash, Vec<u8>)],
) {
    let entry = Entry {
        catalog_id: state.catalog_id,
        seq: state.head_seq() + 1,
        prev: state.head_hash(),
        time: envs_store::ids::now(),
        signer: signer.fingerprint(),
        ops,
    };
    let bytes = encode_entry(&entry);
    let sig = signer.sign(&entry_message(&bytes));
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute(
        "INSERT INTO log (seq, entry, sig) VALUES (?1, ?2, ?3)",
        rusqlite::params![i64::try_from(entry.seq).unwrap(), &bytes, &sig[..]],
    )
    .unwrap();
    for (hash, bytes) in blobs {
        conn.execute(
            "INSERT INTO blobs (hash, bytes) VALUES (?1, ?2)",
            rusqlite::params![&hash[..], bytes],
        )
        .unwrap();
    }
}

pub fn catalog_path(w: &World) -> PathBuf {
    w.temp.path("c.db")
}

pub fn exists(p: &Path) -> bool {
    p.exists()
}
