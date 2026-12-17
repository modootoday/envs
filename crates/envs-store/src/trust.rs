//! Trust records (section 9.1): one file per `genesis_hash` in the caller's local state
//! directory, never next to the catalog. Encoded as deterministic CBOR.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use envs_core::cbor::{self, Value};
use envs_core::op::{Hash, Uuid};

use crate::error::StoreError;

const TAG: &str = "envs-trust";
const VERSION: u64 = 1;
const SUFFIX: &str = ".trust";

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

impl TrustStore {
    /// Uses `dir`, creating it with mode 0700 when missing.
    ///
    /// # Errors
    /// When the directory cannot be created.
    pub fn new(dir: &Path) -> Result<Self, StoreError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn file_of(&self, genesis_hash: &Hash) -> PathBuf {
        self.dir
            .join(format!("{}{SUFFIX}", envs_crypto::hex::lower(genesis_hash)))
    }

    /// # Errors
    /// When the file exists but cannot be read or decoded.
    pub fn load(&self, genesis_hash: &Hash) -> Result<Option<TrustRecord>, StoreError> {
        match fs::read(self.file_of(genesis_hash)) {
            Ok(bytes) => {
                let record = TrustRecord::decode(&bytes)?;
                if record.genesis_hash != *genesis_hash {
                    return Err(StoreError::TrustRecord("file name and genesis hash differ"));
                }
                Ok(Some(record))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes the record through a temporary file and a rename, mode 0600.
    ///
    /// # Errors
    /// On any I/O failure.
    pub fn save(&self, record: &TrustRecord) -> Result<(), StoreError> {
        let target = self.file_of(&record.genesis_hash);
        let temp = target.with_extension("trust.tmp");
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temp)?;
            file.write_all(&record.encode())?;
            file.sync_all()?;
        }
        fs::rename(&temp, &target)?;
        Ok(())
    }

    /// Every record in the store.
    ///
    /// # Errors
    /// When the directory or a record cannot be read.
    pub fn all(&self) -> Result<Vec<TrustRecord>, StoreError> {
        let mut out = Vec::new();
        for item in fs::read_dir(&self.dir)? {
            let path = item?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("trust") {
                out.push(TrustRecord::decode(&fs::read(&path)?)?);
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
                    self.save(&other)?;
                }
            }
            if !record.paths.contains(&key) {
                record.paths.push(key);
            }
        }
        self.save(&record)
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
        let mut record = self.load(genesis_hash)?.ok_or(StoreError::NotTrusted {
            genesis_hash: *genesis_hash,
        })?;
        record.last = Some((seq, *entry_hash));
        self.save(&record)
    }
}
