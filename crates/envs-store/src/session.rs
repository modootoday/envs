//! A verified, opened catalog: the section 9.2 open procedure, reads, and the one path
//! through which every writer appends (section 11).

use std::path::Path;

use envs_core::op::{Entry, Hash, Op, Role, encode_entry};
use envs_crypto::identity::Identity;
use envs_crypto::v5::{entry_hash, entry_message};

use crate::error::{ReadError, ReplayError, StoreError};
use crate::file::{Append, Catalog, LogRow};
use crate::keys::{Keys, Unlock};
use crate::read::{self, Secret, Selector};
use crate::replay::{self, CatalogState};
use crate::trust::{TrustRecord, TrustStore, path_key};

#[derive(Debug)]
pub struct Session {
    pub(crate) catalog: Catalog,
    pub(crate) state: CatalogState,
    pub(crate) trust: TrustStore,
    /// Rows from this sequence on were rejected and accepted as a truncation by the user.
    pub(crate) truncate_from: Option<u64>,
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
    /// deletes the rejected rows in its own transaction.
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
        let catalog = Catalog::open(path)?;
        let rows = catalog.rows()?;
        let first = rows
            .first()
            .filter(|r| r.seq == 1)
            .ok_or(StoreError::Replay(ReplayError {
                seq: 1,
                reason: "the log has no entry at seq 1",
            }))?;
        let genesis = entry_hash(&first.entry, &first.sig);
        if let Some(want) = expected_genesis
            && *want != genesis
        {
            return Err(StoreError::Replaced {
                expected: *want,
                found: genesis,
            });
        }
        let key = path_key(path)?;
        if let Some(want) = trust.expected_at(&key, &genesis)? {
            return Err(StoreError::Replaced {
                expected: want,
                found: genesis,
            });
        }
        let mut record = trust.load(&genesis)?.ok_or(StoreError::NotTrusted {
            genesis_hash: genesis,
        })?;
        if record
            .catalog_id
            .is_some_and(|id| id != *catalog.catalog_id())
        {
            return Err(StoreError::TrustRecord(
                "catalog_id differs from the trust record",
            ));
        }
        let last_seq = record.last.map_or(0, |(seq, _)| seq);
        let state = match replay::replay(catalog.catalog_id(), &rows) {
            Ok(state) if accept.is_none() => state,
            Ok(_) => {
                return Err(StoreError::Input(
                    "the log has no replay failure to truncate",
                ));
            }
            Err(e) if e.seq <= last_seq => return Err(StoreError::Tampered(e)),
            Err(e) if accept == Some(e.seq) => {
                let keep: Vec<LogRow> = rows.into_iter().filter(|r| r.seq < e.seq).collect();
                replay::replay(catalog.catalog_id(), &keep).map_err(StoreError::Replay)?
            }
            Err(_) if accept.is_some() => {
                return Err(StoreError::Input(
                    "the log does not fail at the accepted sequence",
                ));
            }
            Err(e) => return Err(StoreError::Replay(e)),
        };
        if let Some((seq, hash)) = record.last {
            if state.head_seq() < seq {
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
        if !record.paths.contains(&key) {
            record.paths.push(key);
        }
        trust.save(&record)?;
        Ok(Self {
            catalog,
            state,
            trust,
            truncate_from: accept,
        })
    }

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
        trust.save(&record)?;
        trust.trust(&state.genesis_hash, Some(catalog.path()))?;
        Ok(Self {
            catalog,
            state,
            trust,
            truncate_from: None,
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

    /// The writer re-reads the log and refuses when it moved since it was verified.
    fn check_head(&self) -> Result<(), StoreError> {
        let rows = self.catalog.rows()?;
        let kept = rows
            .iter()
            .filter(|r| self.truncate_from.is_none_or(|from| r.seq < from));
        let mut count = 0u64;
        let mut last = None;
        for row in kept {
            count += 1;
            last = Some(entry_hash(&row.entry, &row.sig));
        }
        if count != self.state.head_seq() || last != Some(self.state.head_hash()) {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    /// Signs and appends one entry with its blobs in one transaction, after replaying it
    /// against the verified state. Returns its sequence.
    pub(crate) fn commit(
        &mut self,
        signer: &Identity,
        ops: Vec<Op>,
        extra: &Append<'_>,
    ) -> Result<u64, StoreError> {
        self.check_head()?;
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
        let append = Append {
            blobs: extra.blobs.clone(),
            delete_blobs: extra.delete_blobs.clone(),
            truncate_from: self.truncate_from,
        };
        self.catalog.append(&row, &append)?;
        self.truncate_from = None;
        self.state = next;
        let mut record =
            self.trust
                .load(&self.state.genesis_hash)?
                .ok_or(StoreError::NotTrusted {
                    genesis_hash: self.state.genesis_hash,
                })?;
        let moves_forward = record.last.is_none_or(|(seq, _)| seq < row.seq);
        if moves_forward {
            record.last = Some((row.seq, self.state.head_hash()));
            self.trust.save(&record)?;
        }
        Ok(row.seq)
    }
}
