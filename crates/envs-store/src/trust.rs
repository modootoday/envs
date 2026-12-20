//! Trust records (section 9.1): one file per `genesis_hash` in the caller's local state
//! directory, never next to the catalog. Encoded as deterministic CBOR.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use envs_core::cbor::{self, Value};
use envs_core::op::{Hash, Uuid};

use crate::error::StoreError;
use crate::platform;

const TAG: &str = "envs-trust";
const VERSION: u64 = 1;
const SUFFIX: &str = ".trust";
const LOCK: &str = "store.lock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRecord {
    /// Unknown until the catalog is first opened when trust came from the hash alone.
    pub catalog_id: Option<Uuid>,
    pub genesis_hash: Hash,
    /// `(seq, entry_hash)` of the newest accepted entry.
    pub last: Option<(u64, Hash)>,
    /// Canonical paths the catalog was seen at.
    pub paths: Vec<String>,
}

impl TrustRecord {
    fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::Text(TAG.into()),
            Value::Uint(VERSION),
            self.catalog_id
                .map_or(Value::Null, |id| Value::Bytes(id.to_vec())),
            Value::Bytes(self.genesis_hash.to_vec()),
            self.last.map_or(Value::Null, |(seq, hash)| {
                Value::Array(vec![Value::Uint(seq), Value::Bytes(hash.to_vec())])
            }),
            Value::Array(self.paths.iter().cloned().map(Value::Text).collect()),
        ]))
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let bad = StoreError::TrustRecord;
        let Ok(Value::Array(items)) = cbor::decode(bytes) else {
            return Err(bad("not a CBOR array"));
        };
        let [tag, version, catalog_id, genesis, last, paths] =
            <[Value; 6]>::try_from(items).map_err(|_| bad("wrong length"))?;
        if tag != Value::Text(TAG.into()) || version != Value::Uint(VERSION) {
            return Err(bad("unknown tag or version"));
        }
        let fixed32 = |v: Value| -> Result<Hash, StoreError> {
            match v {
                Value::Bytes(b) => b.try_into().map_err(|_| bad("hash length")),
                _ => Err(bad("hash type")),
            }
        };
        let catalog_id = match catalog_id {
            Value::Null => None,
            Value::Bytes(b) => Some(b.try_into().map_err(|_| bad("catalog_id length"))?),
            _ => return Err(bad("catalog_id type")),
        };
        let last = match last {
            Value::Null => None,
            Value::Array(pair) => {
                let [seq, hash] = <[Value; 2]>::try_from(pair).map_err(|_| bad("last length"))?;
                let Value::Uint(seq) = seq else {
                    return Err(bad("last seq type"));
                };
                Some((seq, fixed32(hash)?))
            }
            _ => return Err(bad("last type")),
        };
        let Value::Array(paths) = paths else {
            return Err(bad("paths type"));
        };
        let paths = paths
            .into_iter()
            .map(|p| match p {
                Value::Text(t) => Ok(t),
                _ => Err(bad("path type")),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            catalog_id,
            genesis_hash: fixed32(genesis)?,
            last,
            paths,
        })
    }
}

/// The directory holding the trust records.
#[derive(Debug, Clone)]
pub struct TrustStore {
    dir: PathBuf,
}

/// The canonical text form of a catalog path, as stored in `paths`.
///
/// # Errors
/// When the path cannot be resolved.
pub fn path_key(path: &Path) -> Result<String, StoreError> {
    Ok(fs::canonicalize(path)?.to_string_lossy().into_owned())
}

/// Refuses a trust directory or record that group or other can read or write.
pub(crate) fn private(meta: &fs::Metadata, what: &'static str) -> Result<(), StoreError> {
    if platform::open_to_others(meta) {
        Err(StoreError::TrustRecord(what))
    } else {
        Ok(())
    }
}

fn read_record(path: &Path) -> Result<Option<TrustRecord>, StoreError> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    private(
        &file.metadata()?,
        "a trust record is open to group or other",
    )?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    TrustRecord::decode(&bytes).map(Some)
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file =
        platform::private_file(OpenOptions::new().write(true).create_new(true)).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Held while a record is loaded, compared and saved; released when dropped.
pub(crate) struct StoreLock {
    _file: fs::File,
}

impl TrustStore {
    /// Uses `dir`, creating it with mode 0700 when missing. Refuses a directory that group
    /// or other can read or write.
    ///
    /// # Errors
    /// When the directory cannot be created or is not private.
    pub fn new(dir: &Path) -> Result<Self, StoreError> {
        platform::private_dir(fs::DirBuilder::new().recursive(true)).create(dir)?;
        private(
            &fs::metadata(dir)?,
            "the trust directory is open to group or other",
        )?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    fn file_of(&self, genesis_hash: &Hash) -> PathBuf {
        self.dir
            .join(format!("{}{SUFFIX}", envs_crypto::hex::lower(genesis_hash)))
    }

    /// An exclusive advisory lock over the whole store.
    pub(crate) fn lock(&self) -> Result<StoreLock, StoreError> {
        let file = platform::private_file(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false),
        )
        .open(self.dir.join(LOCK))?;
        file.lock()?;
        Ok(StoreLock { _file: file })
    }

    /// # Errors
    /// When the file exists but cannot be read, is not private, or does not decode.
    pub fn load(&self, genesis_hash: &Hash) -> Result<Option<TrustRecord>, StoreError> {
        let record = read_record(&self.file_of(genesis_hash))?;
        if record
            .as_ref()
            .is_some_and(|r| r.genesis_hash != *genesis_hash)
        {
            return Err(StoreError::TrustRecord("file name and genesis hash differ"));
        }
        Ok(record)
    }

    /// Writes the record durably: a new 0600 temporary file with a random name, synced,
    /// renamed over the record, then the directory synced. The caller holds the lock.
    fn write(&self, record: &TrustRecord) -> Result<(), StoreError> {
        let target = self.file_of(&record.genesis_hash);
        let suffix = envs_crypto::hex::lower(&envs_crypto::random::bytes::<8>()?);
        let temp = target.with_extension(format!("trust.{suffix}.tmp"));
        let written = write_synced(&temp, &record.encode()).and_then(|()| {
            fs::rename(&temp, &target)?;
            Ok(())
        });
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        }
        written?;
        platform::sync_dir(&self.dir)?;
        Ok(())
    }

    /// Loads, changes and saves one record under the store lock. `change` sees the record
    /// as it is now on disk and returns the record to write, if any, and a result. Crate
    /// only: a `change` that calls back into the store would wait on its own lock.
    ///
    /// # Errors
    /// What `change` returns, or an I/O or record failure.
    pub(crate) fn update<R>(
        &self,
        genesis_hash: &Hash,
        change: impl FnOnce(Option<TrustRecord>) -> Result<(Option<TrustRecord>, R), StoreError>,
    ) -> Result<R, StoreError> {
        let _lock = self.lock()?;
        let (record, out) = change(self.load(genesis_hash)?)?;
        if let Some(record) = record {
            if record.genesis_hash != *genesis_hash {
                return Err(StoreError::TrustRecord(
                    "an update changed the genesis hash",
                ));
            }
            self.write(&record)?;
        }
        Ok(out)
    }

    /// Moves `last` forward to `(seq, hash)` after an append; `chain[i]` is the writer's
    /// entry hash at sequence `i + 1`. It never moves backward: a record past `seq` is left
    /// alone, and one whose `last` is not on the writer's chain is a fork.
    ///
    /// # Errors
    /// `NotTrusted`, `Fork`, or an I/O failure.
    pub fn advance(
        &self,
        genesis_hash: &Hash,
        (seq, hash): (u64, Hash),
        chain: &[Hash],
    ) -> Result<(), StoreError> {
        let hash_at = |at: u64| {
            let index = usize::try_from(at).ok()?.checked_sub(1)?;
            chain.get(index).copied()
        };
        self.update(genesis_hash, |record| {
            let mut record = record.ok_or(StoreError::NotTrusted {
                genesis_hash: *genesis_hash,
            })?;
            if let Some((at, known)) = record.last {
                if at > seq {
                    return Ok((None, ()));
                }
                if hash_at(at) != Some(known) {
                    return Err(StoreError::Fork { seq: at });
                }
                if at == seq {
                    return Ok((None, ()));
                }
            }
            record.last = Some((seq, hash));
            Ok((Some(record), ()))
        })
    }

    /// Every record in the store.
    ///
    /// # Errors
    /// When the directory or a record cannot be read.
    pub fn all(&self) -> Result<Vec<TrustRecord>, StoreError> {
        let mut out = Vec::new();
        for item in fs::read_dir(&self.dir)? {
            let path = item?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("trust")
                && let Some(record) = read_record(&path)?
            {
                out.push(record);
            }
        }
        Ok(out)
    }

    /// The genesis hash another record expects at this path, if any (section 9.2 step 2).
    ///
    /// # Errors
    /// When a record cannot be read.
    pub fn expected_at(&self, path: &str, found: &Hash) -> Result<Option<Hash>, StoreError> {
        Ok(self
            .all()?
            .into_iter()
            .find(|r| r.genesis_hash != *found && r.paths.iter().any(|p| p == path))
            .map(|r| r.genesis_hash))
    }

    /// Explicit user trust of a genesis hash (`envs trust <genesis_hash>`). With a path, that
    /// path is moved to this record, so another record no longer reports it as replaced.
    ///
    /// # Errors
    /// On any I/O failure.
    pub fn trust(&self, genesis_hash: &Hash, path: Option<&Path>) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let mut record = self.load(genesis_hash)?.unwrap_or(TrustRecord {
            catalog_id: None,
            genesis_hash: *genesis_hash,
            last: None,
            paths: Vec::new(),
        });
        if let Some(path) = path {
            let key = path_key(path)?;
            for mut other in self.all()? {
                if other.genesis_hash != *genesis_hash && other.paths.contains(&key) {
                    other.paths.retain(|p| *p != key);
                    self.write(&other)?;
                }
            }
            if !record.paths.contains(&key) {
                record.paths.push(key);
            }
        }
        self.write(&record)
    }

    /// Undoes what creating the catalog `genesis_hash` did to the store, after its file failed:
    /// removes its record, unless `before` already held it, and gives each of its paths back to
    /// the records of `before` that the create took it from. Nothing else changes.
    ///
    /// # Errors
    /// On any I/O or record failure.
    pub(crate) fn undo_create(
        &self,
        before: &[TrustRecord],
        genesis_hash: &Hash,
    ) -> Result<(), StoreError> {
        // Without a record there is nothing to undo, and no lock to take in a store that
        // may be what refused the create.
        if before.iter().any(|b| b.genesis_hash == *genesis_hash)
            || self.load(genesis_hash)?.is_none()
        {
            return Ok(());
        }
        let _lock = self.lock()?;
        let Some(created) = self.load(genesis_hash)? else {
            return Ok(());
        };
        for mut record in self.all()? {
            let Some(old) = before
                .iter()
                .find(|b| b.genesis_hash == record.genesis_hash)
            else {
                continue;
            };
            let lost: Vec<String> = created
                .paths
                .iter()
                .filter(|p| old.paths.contains(p) && !record.paths.contains(p))
                .cloned()
                .collect();
            if !lost.is_empty() {
                record.paths.extend(lost);
                self.write(&record)?;
            }
        }
        fs::remove_file(self.file_of(genesis_hash))?;
        platform::sync_dir(&self.dir)?;
        Ok(())
    }

    /// The explicit reset of section 9.2 step 4: names the entry to trust, even backward.
    ///
    /// # Errors
    /// When there is no record for the hash or on I/O failure.
    pub fn reset(
        &self,
        genesis_hash: &Hash,
        seq: u64,
        entry_hash: &Hash,
    ) -> Result<(), StoreError> {
        self.update(genesis_hash, |record| {
            let mut record = record.ok_or(StoreError::NotTrusted {
                genesis_hash: *genesis_hash,
            })?;
            record.last = Some((seq, *entry_hash));
            Ok((Some(record), ()))
        })
    }
}
