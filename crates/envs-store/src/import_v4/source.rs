//! Step 1 of section 12: a private copy of the version 4 file (and its WAL), opened with the
//! section 8 settings, an allow-listed schema and only the columns the import needs.

use std::collections::HashSet;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use envs_crypto::kdf::sha256;
use envs_crypto::{hex, random};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

use super::ImportError;
use crate::file::harden;
use crate::platform;

const TABLES: [&str; 12] = [
    "schema_meta",
    "sources",
    "keys",
    "items",
    "releases",
    "pointer",
    "dek_wraps",
    "kek_history",
    "audit",
    "alias_retired",
    "template_ref",
    "watch_targets",
];

const NAMED_INDEXES: [&str; 2] = ["items_by_key", "items_by_revision"];

/// The largest version 4 file, and the largest WAL file, that is read (section 12 step 1).
pub(crate) const MAX_FILE: u64 = 256 * 1024 * 1024;

const SCRATCH_PREFIX: &str = "envs-import-v4-";

/// A scratch directory older than this is left over from an import that was killed.
const STALE_SCRATCH: Duration = Duration::from_hours(24);

/// A private temporary directory holding the copy; removed on drop.
#[derive(Debug)]
pub(crate) struct Scratch {
    pub dir: PathBuf,
}

impl Scratch {
    fn new() -> Result<Self, ImportError> {
        let temp = std::env::temp_dir();
        sweep_stale(&temp);
        let tag = hex::lower(&random::bytes::<12>()?);
        let dir = temp.join(format!("{SCRATCH_PREFIX}{tag}"));
        platform::private_dir(&mut DirBuilder::new()).create(&dir)?;
        Ok(Self { dir })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Removes scratch directories a killed import left behind. Best effort: only real
/// directories with the import prefix, older than a day, that this user may remove.
fn sweep_stale(temp: &Path) {
    let Ok(entries) = std::fs::read_dir(temp) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let stale = entry.file_name().to_str().is_some_and(|n| {
            n.strip_prefix(SCRATCH_PREFIX)
                .is_some_and(|tag| tag.len() == 24 && tag.bytes().all(|b| b.is_ascii_hexdigit()))
        }) && std::fs::symlink_metadata(entry.path()).is_ok_and(|m| {
            m.is_dir()
                && m.modified()
                    .ok()
                    .and_then(|t| now.duration_since(t).ok())
                    .is_some_and(|age| age > STALE_SCRATCH)
        });
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), ImportError> {
    let mut file =
        platform::private_file(OpenOptions::new().write(true).create_new(true)).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Reads a regular file of at most `MAX_FILE` bytes. Symbolic links are followed, as a user
/// may keep a catalog behind one, but what they name must be a regular file: checked before
/// opening, so a FIFO or device is never opened, and again on the opened handle.
fn read_regular(path: &Path) -> Result<Option<Vec<u8>>, ImportError> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Err(ImportError::Source(
            "the file or its -wal is not a regular file",
        ));
    }
    if meta.len() > MAX_FILE {
        return Err(ImportError::Source(
            "the file or its -wal is larger than 256 MiB",
        ));
    }
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ImportError::Source(
            "the file or its -wal is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE {
        return Err(ImportError::Source(
            "the file or its -wal is larger than 256 MiB",
        ));
    }
    Ok(Some(bytes))
}

/// The opened copy, its scratch directory and the SHA-256 of the original file's bytes.
#[derive(Debug)]
pub(crate) struct Source {
    pub conn: Connection,
    pub scratch: Scratch,
    pub file_sha256: [u8; 32],
    pub schema_version: u32,
}

/// Copies `original` (and `original-wal`) into a private directory and opens the copy. The
/// original is only ever read as bytes, never opened by SQLite.
pub(crate) fn open(original: &Path) -> Result<Source, ImportError> {
    let main = read_regular(original)?.ok_or(ImportError::Source("the file does not exist"))?;
    let mut wal_path = original.as_os_str().to_owned();
    wal_path.push("-wal");
    let wal = read_regular(Path::new(&wal_path))?;
    let scratch = Scratch::new()?;
    let copy = scratch.path("v4.db");
    write_private(&copy, &main)?;
    if let Some(wal) = wal {
        write_private(&scratch.path("v4.db-wal"), &wal)?;
    }
    let file_sha256 = sha256(&main);
    drop(main);
    let conn = Connection::open_with_flags(
        &copy,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ImportError::Source("the file is not an SQLite database"))?;
    harden(&conn)?;
    check_schema(&conn)?;
    let schema_version = schema_version(&conn)?;
    Ok(Source {
        conn,
        scratch,
        file_sha256,
        schema_version,
    })
}

fn text(row: &rusqlite::Row<'_>, i: usize) -> Result<Option<String>, ImportError> {
    match row.get_ref(i)? {
        ValueRef::Text(t) => Ok(Some(String::from_utf8_lossy(t).into_owned())),
        ValueRef::Null => Ok(None),
        _ => Err(ImportError::Source("sqlite_schema holds a non-text value")),
    }
}

fn is_autoindex(name: &str, table: &str) -> bool {
    name.strip_prefix("sqlite_autoindex_")
        .and_then(|rest| rest.strip_prefix(table))
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn allowed(kind: &str, name: &str, table: &str) -> bool {
    match kind {
        "table" => name == table && (TABLES.contains(&name) || name == "sqlite_sequence"),
        "index" => {
            TABLES.contains(&table) && (NAMED_INDEXES.contains(&name) || is_autoindex(name, table))
        }
        _ => false,
    }
}

/// Refuses every `sqlite_schema` row outside the allow-list, before any other statement.
fn check_schema(conn: &Connection) -> Result<(), ImportError> {
    let mut stmt = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema")
        .map_err(|_| ImportError::Source("the file is not an SQLite database"))?;
    let mut rows = stmt
        .query([])
        .map_err(|_| ImportError::Source("the file is not an SQLite database"))?;
    while let Some(row) = rows.next()? {
        let (kind, name, table) = (text(row, 0)?, text(row, 1)?, text(row, 2)?);
        let ok = match (kind, name, table) {
            (Some(k), Some(n), Some(t)) => allowed(&k, &n, &t),
            _ => false,
        };
        if !ok {
            return Err(ImportError::Source(
                "sqlite_schema holds a row a version 4 catalog never has",
            ));
        }
        if text(row, 3)?.is_some_and(|sql| is_virtual(&sql)) {
            return Err(ImportError::Source("a table is a virtual table"));
        }
    }
    drop(rows);
    drop(stmt);
    // Only after every row passed: table_xinfo would load a virtual table module.
    for table in TABLES {
        if has_hidden_column(conn, table)? {
            return Err(ImportError::Source(
                "a table has a hidden or generated column",
            ));
        }
    }
    Ok(())
}

/// True for `CREATE VIRTUAL TABLE`, in any case and spacing.
fn is_virtual(sql: &str) -> bool {
    let words: Vec<String> = sql
        .split_ascii_whitespace()
        .take(3)
        .map(str::to_ascii_uppercase)
        .collect();
    words.len() >= 2 && words[0] == "CREATE" && words[1] == "VIRTUAL"
}

/// True when the table has a hidden or generated column; false when it does not exist.
fn has_hidden_column(conn: &Connection, table: &str) -> Result<bool, ImportError> {
    let mut stmt = conn.prepare("SELECT hidden FROM pragma_table_xinfo(?1)")?;
    let mut rows = stmt.query([table])?;
    while let Some(row) = rows.next()? {
        if !matches!(row.get_ref(0)?, ValueRef::Integer(0)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn schema_version(conn: &Connection) -> Result<u32, ImportError> {
    let mut stmt = conn
        .prepare("SELECT version FROM schema_meta WHERE id = 1")
        .map_err(|_| ImportError::Source("schema_meta.version is missing"))?;
    let mut rows = stmt.query([])?;
    let row = rows
        .next()?
        .ok_or(ImportError::Source("schema_meta has no row"))?;
    let ValueRef::Integer(version) = row.get_ref(0)? else {
        return Err(ImportError::Source("schema_meta.version is not an integer"));
    };
    match u32::try_from(version) {
        Ok(v @ 1..=4) => Ok(v),
        _ => Err(ImportError::SchemaVersion(version)),
    }
}

/// A source row: `source_id` and `alias`.
#[derive(Debug, Clone)]
pub(crate) struct SourceRow {
    pub source_id: String,
    pub alias: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ReleaseRow {
    pub revision_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub(crate) struct WrapRow {
    pub wrap_id: String,
    pub method: String,
    pub salt: Vec<u8>,
    pub n: u64,
    pub r: u32,
    pub p: u32,
    pub envelope: Vec<u8>,
    pub retired: bool,
}

/// An item as stored; its types are checked when it is opened, so a bad row is skipped.
#[derive(Debug)]
pub(crate) struct ItemRow {
    pub source_id: Option<String>,
    pub key_hash: Option<Vec<u8>>,
    pub revision_id: Option<String>,
    pub envelope: Option<Vec<u8>>,
}

fn missing(_: rusqlite::Error) -> ImportError {
    ImportError::Source("a table or column the import needs is missing")
}

fn opt_text(row: &rusqlite::Row<'_>, i: usize) -> Result<Option<String>, ImportError> {
    Ok(match row.get_ref(i)? {
        ValueRef::Text(t) => std::str::from_utf8(t).ok().map(str::to_owned),
        _ => None,
    })
}

fn opt_blob(row: &rusqlite::Row<'_>, i: usize) -> Result<Option<Vec<u8>>, ImportError> {
    Ok(match row.get_ref(i)? {
        ValueRef::Blob(b) => Some(b.to_vec()),
        _ => None,
    })
}

fn opt_int(row: &rusqlite::Row<'_>, i: usize) -> Result<Option<i64>, ImportError> {
    Ok(match row.get_ref(i)? {
        ValueRef::Integer(n) => Some(n),
        _ => None,
    })
}

impl Source {
    pub fn sources(&self) -> Result<Vec<SourceRow>, ImportError> {
        let mut stmt = self
            .conn
            .prepare("SELECT source_id, alias FROM sources")
            .map_err(missing)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        while let Some(row) = rows.next()? {
            let (Some(source_id), Some(alias)) = (opt_text(row, 0)?, opt_text(row, 1)?) else {
                return Err(ImportError::Source("a sources row is not text"));
            };
            if !seen.insert(source_id.clone()) {
                return Err(ImportError::Source("two sources share a source_id"));
            }
            out.push(SourceRow { source_id, alias });
        }
        Ok(out)
    }

    pub fn releases(&self) -> Result<Vec<ReleaseRow>, ImportError> {
        let mut stmt = self
            .conn
            .prepare("SELECT revision_id, created_at FROM releases")
            .map_err(missing)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        while let Some(row) = rows.next()? {
            let Some(revision_id) = opt_text(row, 0)? else {
                return Err(ImportError::Source("a releases row is not text"));
            };
            if !seen.insert(revision_id.clone()) {
                return Err(ImportError::Source("two releases share a revision_id"));
            }
            let created_at = opt_text(row, 1)?.unwrap_or_default();
            out.push(ReleaseRow {
                revision_id,
                created_at,
            });
        }
        Ok(out)
    }

    pub fn pointer(&self) -> Result<Option<String>, ImportError> {
        let mut stmt = self
            .conn
            .prepare("SELECT revision_id FROM pointer WHERE id = 1")
            .map_err(missing)?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(row) => Ok(opt_text(row, 0)?),
            None => Ok(None),
        }
    }

    pub fn wraps(&self) -> Result<Vec<WrapRow>, ImportError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT wrap_id, method, salt, scrypt_n, scrypt_r, scrypt_p, envelope, \
                 retired_at FROM dek_wraps",
            )
            .map_err(missing)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let parsed = (|| {
                Some(WrapRow {
                    wrap_id: opt_text(row, 0).ok()??,
                    method: opt_text(row, 1).ok()??,
                    salt: opt_blob(row, 2).ok()??,
                    n: u64::try_from(opt_int(row, 3).ok()??).ok()?,
                    r: u32::try_from(opt_int(row, 4).ok()??).ok()?,
                    p: u32::try_from(opt_int(row, 5).ok()??).ok()?,
                    envelope: opt_blob(row, 6).ok()??,
                    retired: !matches!(row.get_ref(7).ok()?, ValueRef::Null),
                })
            })();
            // A malformed wrap row cannot open; it is left out like a wrap of another method.
            if let Some(wrap) = parsed {
                out.push(wrap);
            }
        }
        Ok(out)
    }

    pub fn items(&self) -> Result<Vec<ItemRow>, ImportError> {
        let mut stmt = self
            .conn
            .prepare("SELECT source_id, key_hash, revision_id, envelope FROM items")
            .map_err(missing)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(ItemRow {
                source_id: opt_text(row, 0)?,
                key_hash: opt_blob(row, 1)?,
                revision_id: opt_text(row, 2)?,
                envelope: opt_blob(row, 3)?,
            });
        }
        Ok(out)
    }
}
