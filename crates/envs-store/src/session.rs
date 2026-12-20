//! A verified, opened catalog: the section 9.2 open procedure, reads, and the one path
//! through which every writer appends (section 11).

use std::collections::BTreeMap;
use std::path::Path;

use envs_core::op::{Entry, Hash, Op, Role, State, decode_entry, encode_entry};
use envs_core::rules::valid_sealed_len;
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::{entry_hash, entry_message};

use crate::error::{ReadError, ReplayError, StoreError};
use crate::file::{Append, Catalog, Expect, LogRow, SEQ_NOT_POSITIVE};
use crate::keys::{Keys, Unlock};
use crate::read::{self, Secret, Selector};
use crate::replay::{self, CatalogState};
use crate::trust::{TrustRecord, TrustStore, path_key};

#[derive(Debug)]
pub struct Session {
    pub(crate) catalog: Catalog,
    pub(crate) state: CatalogState,
    pub(crate) trust: TrustStore,
    /// `(seq, entry_hash)` of the rows the user accepted to drop as a truncation; the next
    /// append deletes them only if they are still exactly these.
    pub(crate) rejected: Vec<(u64, Hash)>,
}

fn check_catalog_id(record: &TrustRecord, found: &[u8; 16]) -> Result<(), StoreError> {
    if record.catalog_id.is_some_and(|id| id != *found) {
        return Err(StoreError::TrustRecord(
            "catalog_id differs from the trust record",
        ));
    }
    Ok(())
}

/// What a writer must be for an operation it signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    Owner,
    /// An owner, or a writer that holds this set.
    WriteSet([u8; 16]),
}

impl Session {
    /// Opens a catalog in the exact step order of section 9.2. `expected_genesis` is the
    /// project configuration's genesis hash, if it names one.
    ///
    /// # Errors
    /// `Replaced`, `NotTrusted`, `Tampered`, `Replay`, `Rollback`, `Fork`, or a file error.
    pub fn open(
        path: &Path,
        trust: TrustStore,
        expected_genesis: Option<&Hash>,
    ) -> Result<Self, StoreError> {
        Self::open_with(path, trust, expected_genesis, None)
    }

    /// Opens a catalog whose replay fails at `failing_seq`, above the trusted `last.seq`,
    /// after the user explicitly accepted the truncation (section 6.1). The next append
    /// deletes the rejected rows in its own transaction, and refuses with `Conflict` when
    /// the rows above the head are no longer exactly the ones rejected here.
    ///
    /// # Errors
    /// As `open`, and `Input` when the log does not fail exactly at `failing_seq`.
    pub fn open_accepting_truncation(
        path: &Path,
        trust: TrustStore,
        expected_genesis: Option<&Hash>,
        failing_seq: u64,
    ) -> Result<Self, StoreError> {
        Self::open_with(path, trust, expected_genesis, Some(failing_seq))
    }

    fn open_with(
        path: &Path,
        trust: TrustStore,
        expected_genesis: Option<&Hash>,
        accept: Option<u64>,
    ) -> Result<Self, StoreError> {
        let key = path_key(path)?;
        let catalog = match Catalog::open(path) {
            Err(StoreError::File(SEQ_NOT_POSITIVE)) if seen_at(&trust, &key)? => {
                return Err(StoreError::Tampered(ReplayError {
                    seq: 1,
                    reason: "a log row has a sequence below 1",
                }));
            }
            opened => opened?,
        };
        let mut rows = catalog.rows()?;
        let mut may_retry = true;
        loop {
            let opening = Opening {
                catalog: &catalog,
                trust: &trust,
                key: &key,
                expected_genesis,
                accept,
            };
            if let Some((state, rejected)) = opening.verify(rows, may_retry)? {
                return Ok(Self {
                    catalog,
                    state,
                    trust,
                    rejected,
                });
            }
            may_retry = false;
            rows = catalog.rows()?;
        }
    }

    /// The log has no entry at seq 1. A trust record that has seen this path with entries
    /// makes that tampering; otherwise it is a plain replay failure.
    fn no_genesis(trust: &TrustStore, key: &str) -> Result<StoreError, StoreError> {
        let failure = ReplayError {
            seq: 1,
            reason: "the log has no entry at seq 1",
        };
        Ok(if seen_at(trust, key)? {
            StoreError::Tampered(failure)
        } else {
            StoreError::Replay(failure)
        })
    }
}

/// Whether a trust record has seen a log with entries at this path.
fn seen_at(trust: &TrustStore, key: &str) -> Result<bool, StoreError> {
    Ok(trust
        .all()?
        .iter()
        .any(|r| r.paths.iter().any(|p| p == key) && r.last.is_some_and(|(seq, _)| seq >= 1)))
}

/// Everything one pass of the section 9.2 checks reads besides the rows.
struct Opening<'a> {
    catalog: &'a Catalog,
    trust: &'a TrustStore,
    key: &'a str,
    expected_genesis: Option<&'a Hash>,
    accept: Option<u64>,
}

#[cfg(test)]
thread_local! {
    /// Runs once between the replay of an open and its trust record update.
    static BEFORE_TRUST: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn before_trust() {
    if let Some(hook) = BEFORE_TRUST.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// The replayed state of a verified open and the rows it accepted to drop.
type Verified = (CatalogState, Vec<(u64, Hash)>);

impl Opening<'_> {
    /// One pass over `rows`. `None` asks for one more pass: the trust record is past the
    /// replayed head, but the file has grown that far since its rows were read, so a
    /// concurrent writer, not a rollback, may have moved it.
    fn verify(&self, rows: Vec<LogRow>, may_retry: bool) -> Result<Option<Verified>, StoreError> {
        let Opening {
            catalog,
            trust,
            key,
            expected_genesis,
            accept,
        } = *self;
        let Some(first) = rows.first().filter(|r| r.seq == 1) else {
            return Err(Session::no_genesis(trust, key)?);
        };
        let genesis = entry_hash(&first.entry, &first.sig);
        if let Some(want) = expected_genesis
            && *want != genesis
        {
            return Err(StoreError::Replaced {
                expected: *want,
                found: genesis,
            });
        }
        if let Some(want) = trust.expected_at(key, &genesis)? {
            return Err(StoreError::Replaced {
                expected: want,
                found: genesis,
            });
        }
        let record = trust.load(&genesis)?.ok_or(StoreError::NotTrusted {
            genesis_hash: genesis,
        })?;
        check_catalog_id(&record, catalog.catalog_id())?;
        let last_seq = record.last.map_or(0, |(seq, _)| seq);
        let (state, rejected) = match replay::replay(catalog.catalog_id(), &rows) {
            Ok(state) if accept.is_none() => (state, Vec::new()),
            Ok(_) => {
                return Err(StoreError::Input(
                    "the log has no replay failure to truncate",
                ));
            }
            Err(e) if e.seq <= last_seq => return Err(StoreError::Tampered(e)),
            Err(e) if accept == Some(e.seq) => {
                let (keep, drop): (Vec<LogRow>, Vec<LogRow>) =
                    rows.into_iter().partition(|r| r.seq < e.seq);
                let state =
                    replay::replay(catalog.catalog_id(), &keep).map_err(StoreError::Replay)?;
                let rejected = drop
                    .iter()
                    .map(|r| (r.seq, entry_hash(&r.entry, &r.sig)))
                    .collect();
                (state, rejected)
            }
            Err(_) if accept.is_some() => {
                return Err(StoreError::Input(
                    "the log does not fail at the accepted sequence",
                ));
            }
            Err(e) => return Err(StoreError::Replay(e)),
        };
        #[cfg(test)]
        before_trust();
        let again = trust.update(&genesis, |record| {
            let mut record = record.ok_or(StoreError::NotTrusted {
                genesis_hash: genesis,
            })?;
            check_catalog_id(&record, catalog.catalog_id())?;
            if let Some((seq, hash)) = record.last {
                if state.head_seq() < seq {
                    if may_retry && catalog.max_seq()? >= seq {
                        return Ok((None, true));
                    }
                    return Err(StoreError::Rollback {
                        last_seq: seq,
                        log_seq: state.head_seq(),
                    });
                }
                if state.hash_at(seq) != Some(hash) {
                    return Err(StoreError::Fork { seq });
                }
            }
            record.catalog_id = Some(*catalog.catalog_id());
            record.last = Some((state.head_seq(), state.head_hash()));
            if !record.paths.iter().any(|p| p == key) {
                record.paths.push(key.to_owned());
            }
            Ok((Some(record), false))
        })?;
        Ok((!again).then_some((state, rejected)))
    }
}

impl Session {
    pub(crate) fn created(
        catalog: Catalog,
        state: CatalogState,
        trust: TrustStore,
    ) -> Result<Self, StoreError> {
        let record = TrustRecord {
            catalog_id: Some(state.catalog_id),
            genesis_hash: state.genesis_hash,
            last: Some((state.head_seq(), state.head_hash())),
            paths: vec![path_key(catalog.path())?],
        };
        trust.update(&state.genesis_hash, |_| Ok((Some(record), ())))?;
        trust.trust(&state.genesis_hash, Some(catalog.path()))?;
        Ok(Self {
            catalog,
            state,
            trust,
            rejected: Vec::new(),
        })
    }

    #[must_use]
    pub fn state(&self) -> &CatalogState {
        &self.state
    }

    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// # Errors
    /// `NoAccess` when a recovery code or passphrase opens no root wrap.
    pub fn keys(&self, unlock: Unlock<'_>) -> Result<Keys<'_>, ReadError> {
        Keys::new(&self.state, unlock)
    }

    /// Section 7.5 for one value. `now` is the reader's clock.
    ///
    /// # Errors
    /// A typed read failure; it never changes the validity of the log.
    pub fn read(
        &self,
        unlock: Unlock<'_>,
        set_name: &str,
        name: &str,
        selector: Selector,
        now: &str,
    ) -> Result<Secret, ReadError> {
        let keys = self.keys(unlock)?;
        read::read(
            &self.state,
            &self.catalog,
            &keys,
            set_name,
            name,
            selector,
            now,
        )
    }

    /// Blobs the replayed state references that the store lacks (section 9.2).
    ///
    /// # Errors
    /// When the blob store cannot be read.
    pub fn missing_blobs(&self) -> Result<Vec<Hash>, StoreError> {
        let have: std::collections::HashSet<Hash> =
            self.catalog.blob_hashes()?.into_iter().collect();
        let mut out = Vec::new();
        for secret in self.state.secrets.values() {
            for v in &secret.versions {
                if v.state != envs_core::op::State::Destroyed && !have.contains(&v.payload_hash) {
                    out.push(v.payload_hash);
                }
            }
        }
        Ok(out)
    }

    /// Blobs no `version.put` references; ignored and reported (section 8).
    ///
    /// # Errors
    /// When the blob store cannot be read.
    pub fn unreferenced_blobs(&self) -> Result<Vec<Hash>, StoreError> {
        let known = self.state.referenced_blobs();
        Ok(self
            .catalog
            .blob_hashes()?
            .into_iter()
            .filter(|h| !known.contains(h))
            .collect())
    }

    pub(crate) fn require(&self, signer: &Identity, need: Need) -> Result<Role, StoreError> {
        let role = self
            .state
            .role_of(&signer.fingerprint())
            .ok_or(StoreError::Authority(
                "the signer is not an identity of this catalog",
            ))?;
        let ok = match need {
            Need::Owner => role == Role::Owner,
            Need::WriteSet(set_id) => {
                role == Role::Owner
                    || (role == Role::Writer && self.state.holds(&signer.fingerprint(), &set_id))
            }
        };
        if ok {
            Ok(role)
        } else {
            Err(StoreError::Authority(
                "the signer lacks the role for this operation",
            ))
        }
    }

    /// Signs and appends one entry with its blobs in one transaction, after replaying it
    /// against the verified state. The append transaction checks that the log is still the
    /// one verified (section 11). Returns its sequence. When only the trust record could not
    /// be moved, the entry is in the log and in this session, and the error is
    /// `CommittedTrustNotAdvanced` with its sequence.
    pub(crate) fn commit(
        &mut self,
        signer: &Identity,
        ops: Vec<Op>,
        extra: &Append<'_>,
    ) -> Result<u64, StoreError> {
        let entry = Entry {
            catalog_id: self.state.catalog_id,
            seq: self.state.head_seq() + 1,
            prev: self.state.head_hash(),
            time: crate::ids::now(),
            signer: signer.fingerprint(),
            ops,
        };
        let bytes = encode_entry(&entry);
        let sig = signer.sign(&entry_message(&bytes));
        let row = LogRow {
            seq: entry.seq,
            entry: bytes,
            sig,
        };
        let mut next = self.state.clone();
        replay::apply(&mut next, &row).map_err(StoreError::Replay)?;
        let expect = Expect {
            head_seq: self.state.head_seq(),
            head_hash: self.state.head_hash(),
            rejected: self.rejected.clone(),
        };
        self.catalog.append(&row, extra, &expect)?;
        self.rejected.clear();
        self.state = next;
        let state = &self.state;
        self.trust
            .advance(
                &state.genesis_hash,
                (row.seq, state.head_hash()),
                &state.hashes,
            )
            .map_err(|cause| StoreError::CommittedTrustNotAdvanced {
                seq: row.seq,
                cause: Box::new(cause),
            })?;
        Ok(row.seq)
    }

    /// Verifies and atomically applies a contiguous batch of pulled remote log entries and
    /// referenced sealed blobs (`rows` starting at `self.state.head_seq() + 1`).
    ///
    /// # Errors
    /// Returns `StoreError::Replay`, `File`, or `CommittedTrustNotAdvanced` on any tamper or
    /// missing blob.
    pub fn apply_remote_batch(
        &mut self,
        rows: &[LogRow],
        blobs: &BTreeMap<Hash, Vec<u8>>,
    ) -> Result<usize, StoreError> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut next = self.state.clone();
        let mut deletes_per_row: Vec<Vec<Hash>> = Vec::with_capacity(rows.len());
        let mut puts_per_row: Vec<Vec<(Hash, &[u8])>> = Vec::with_capacity(rows.len());
        for row in rows {
            let expected_seq = next
                .head_seq()
                .checked_add(1)
                .ok_or(StoreError::Input("sequence overflow"))?;
            if row.seq != expected_seq {
                return Err(StoreError::Replay(ReplayError {
                    seq: row.seq,
                    reason: "remote entry sequence does not follow local head",
                }));
            }
            let entry = decode_entry(&row.entry)
                .map_err(|_| StoreError::File("invalid CBOR in remote catalog entry"))?;
            let (puts, deletes) = collect_row_blob_ops(&next, &entry.ops, blobs)?;
            replay::apply(&mut next, row).map_err(StoreError::Replay)?;
            puts_per_row.push(puts);
            deletes_per_row.push(deletes);
        }
        ensure_live_blobs_supplied(&next, &self.catalog, blobs)?;
        let items: Vec<(LogRow, Append<'_>)> = rows
            .iter()
            .zip(puts_per_row.into_iter().zip(deletes_per_row))
            .map(|(r, (puts, deletes))| {
                (
                    r.clone(),
                    Append {
                        blobs: puts,
                        delete_blobs: deletes,
                    },
                )
            })
            .collect();
        let expect = Expect {
            head_seq: self.state.head_seq(),
            head_hash: self.state.head_hash(),
            rejected: self.rejected.clone(),
        };
        self.catalog.append_batch(&items, &expect)?;
        self.rejected.clear();
        let applied = rows.len();
        self.state = next;
        self.trust
            .advance(
                &self.state.genesis_hash,
                (self.state.head_seq(), self.state.head_hash()),
                &self.state.hashes,
            )
            .map_err(|cause| StoreError::CommittedTrustNotAdvanced {
                seq: self.state.head_seq(),
                cause: Box::new(cause),
            })?;
        Ok(applied)
    }
}

type RowBlobOps<'a> = (Vec<(Hash, &'a [u8])>, Vec<Hash>);

fn collect_row_blob_ops<'a>(
    before: &CatalogState,
    ops: &[Op],
    blobs: &'a BTreeMap<Hash, Vec<u8>>,
) -> Result<RowBlobOps<'a>, StoreError> {
    let mut puts = Vec::new();
    let mut deletes = Vec::new();
    for op in ops {
        match op {
            Op::VersionPut {
                payload_hash,
                payload_len,
                ..
            } => {
                if let Some(bytes) = blobs.get(payload_hash) {
                    if sha256(bytes) != *payload_hash
                        || u64::try_from(bytes.len()).ok() != Some(*payload_len)
                        || !valid_sealed_len(*payload_len)
                    {
                        return Err(StoreError::File(
                            "remote sealed blob failed integrity or size check",
                        ));
                    }
                    puts.push((*payload_hash, bytes.as_slice()));
                }
            }
            Op::VersionState {
                secret_id,
                number,
                state: State::Destroyed,
                ..
            } => {
                if let Some(ver) = before
                    .secrets
                    .get(secret_id)
                    .and_then(|sec| sec.version(*number))
                {
                    deletes.push(ver.payload_hash);
                }
            }
            _ => {}
        }
    }
    Ok((puts, deletes))
}

fn ensure_live_blobs_supplied(
    final_state: &CatalogState,
    catalog: &Catalog,
    blobs: &BTreeMap<Hash, Vec<u8>>,
) -> Result<(), StoreError> {
    for sec in final_state.secrets.values() {
        for ver in &sec.versions {
            if ver.state != State::Destroyed && !blobs.contains_key(&ver.payload_hash) {
                let exists_locally = catalog.blob(&ver.payload_hash)?.is_some();
                if !exists_locally {
                    return Err(StoreError::File(
                        "missing sealed blob for non-destroyed remote version",
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use envs_crypto::identity::Identity;

    use super::{BEFORE_TRUST, Session};
    use crate::error::StoreError;
    use crate::trust::TrustStore;

    #[test]
    fn a_writer_racing_the_open_is_not_a_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "envs-store-unit-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("c.db");
        let state = dir.join("state");
        let owner = Rc::new(Identity::generate().unwrap());
        std::fs::create_dir_all(&dir).unwrap();
        drop(Session::create(&path, &owner, "o", TrustStore::new(&state).unwrap()).unwrap());

        // Between this open's replay and its trust update, another writer appends.
        let (at, store, signer) = (path.clone(), state.clone(), Rc::clone(&owner));
        BEFORE_TRUST.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let mut other = Session::open(&at, TrustStore::new(&store).unwrap(), None).unwrap();
                other.set_create(&signer, "raced", &[]).unwrap();
            }));
        });
        let s = Session::open(&path, TrustStore::new(&state).unwrap(), None).unwrap();
        assert!(s.state().set_by_name("raced").is_some());
        drop(s);

        // A record past what the file holds is still a rollback after the one re-read.
        let genesis = {
            let s = Session::open(&path, TrustStore::new(&state).unwrap(), None).unwrap();
            s.state().genesis_hash
        };
        let store = state.clone();
        BEFORE_TRUST.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                TrustStore::new(&store)
                    .unwrap()
                    .reset(&genesis, 9, &[1; 32])
                    .unwrap();
            }));
        });
        assert!(matches!(
            Session::open(&path, TrustStore::new(&state).unwrap(), None),
            Err(StoreError::Rollback { last_seq: 9, .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
