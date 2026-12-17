//! The catalog file (section 8): create, open with the required settings, check rows, append.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use envs_core::op::{Hash, Uuid};
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, params};

use crate::error::StoreError;
use crate::schema;

const MAX_LENGTH: i32 = 64 * 1024 * 1024;

/// One `log` row as stored; replay checks its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRow {
    pub seq: u64,
    pub entry: Vec<u8>,
    pub sig: [u8; 64],
}

/// What one append writes, all in one transaction.
#[derive(Debug, Default)]
pub struct Append<'a> {
    pub blobs: Vec<(Hash, &'a [u8])>,
    pub delete_blobs: Vec<Hash>,
    /// Rows from this sequence on are deleted first: an accepted truncation (section 6.1).
    pub truncate_from: Option<u64>,
}

#[derive(Debug)]
pub struct Catalog {
    conn: Connection,
    path: PathBuf,
    id: Uuid,
    writable: bool,
}

/// Refuses a file whose header selects WAL: bytes 18 and 19 of the header.
fn refuse_wal(path: &Path) -> Result<(), StoreError> {
    let mut head = [0u8; 20];
    let mut file = std::fs::File::open(path)?;
    let mut filled = 0;
    while filled < head.len() {
        let n = file.read(&mut head[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    if filled == head.len() && (head[18] == 2 || head[19] == 2) {
        return Err(StoreError::File("the file header selects WAL"));
    }
    Ok(())
}

fn run_pragma(conn: &Connection, sql: &str) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

fn pragma_text(conn: &Connection, name: &str) -> Result<String, StoreError> {
    let value: rusqlite::types::Value =
        conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))?;
    Ok(match value {
        rusqlite::types::Value::Integer(n) => n.to_string(),
        rusqlite::types::Value::Text(t) => t.to_ascii_lowercase(),
        _ => String::new(),
    })
}

/// The settings every reader and writer applies before reading the schema.
fn harden(conn: &Connection) -> Result<(), StoreError> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_LENGTH)?;
    if conn.limit(Limit::SQLITE_LIMIT_LENGTH)? > MAX_LENGTH {
        return Err(StoreError::File("SQLITE_LIMIT_LENGTH could not be lowered"));
    }
    run_pragma(conn, "PRAGMA trusted_schema = OFF")?;
    run_pragma(conn, "PRAGMA cell_size_check = ON")?;
    run_pragma(conn, "PRAGMA mmap_size = 0")?;
    Ok(())
}

/// The writer settings of sections 8 and 10, checked after they are set.
fn writer_settings(conn: &Connection) -> Result<(), StoreError> {
    run_pragma(conn, "PRAGMA journal_mode = DELETE")?;
    run_pragma(conn, "PRAGMA synchronous = FULL")?;
    run_pragma(conn, "PRAGMA secure_delete = ON")?;
    let ok = pragma_text(conn, "journal_mode")? == "delete"
        && pragma_text(conn, "synchronous")? == "2"
        && pragma_text(conn, "secure_delete")? == "1";
    if !ok {
        return Err(StoreError::File("writer settings did not take effect"));
    }
    Ok(())
}

fn blob_of(row: &rusqlite::Row<'_>, i: usize, what: &'static str) -> Result<Vec<u8>, StoreError> {
    match row.get_ref(i)? {
        ValueRef::Blob(b) => Ok(b.to_vec()),
        _ => Err(StoreError::File(what)),
    }
}

fn int_of(row: &rusqlite::Row<'_>, i: usize, what: &'static str) -> Result<i64, StoreError> {
    match row.get_ref(i)? {
        ValueRef::Integer(n) => Ok(n),
        _ => Err(StoreError::File(what)),
    }
}

impl Catalog {
    /// Creates a new catalog file, mode 0600, with the exact schema and one `meta` row.
    ///
    /// # Errors
    /// When the path exists or SQLite fails.
    pub fn create(path: &Path, catalog_id: &Uuid) -> Result<Self, StoreError> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        harden(&conn)?;
        writer_settings(&conn)?;
        let tx = conn.transaction()?;
        tx.execute(schema::META_SQL, [])?;
        tx.execute(schema::LOG_SQL, [])?;
        tx.execute(schema::BLOBS_SQL, [])?;
        tx.execute(
            "INSERT INTO meta (id, format, catalog_id) VALUES (1, 5, ?1)",
            params![&catalog_id[..]],
        )?;
        tx.commit()?;
        drop(conn);
        Self::open(path)
    }

    /// Opens a catalog: WAL refusal, hardening, the schema check, then the row checks.
    ///
    /// # Errors
    /// `File` for anything section 8 refuses.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        refuse_wal(path)?;
        let rw = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        );
        let (conn, writable) = match rw {
            Ok(conn) => (conn, true),
            Err(_) => (
                Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?,
                false,
            ),
        };
        harden(&conn)?;
        schema::check(&conn)?;
        let writable = writable && !conn.is_readonly(rusqlite::MAIN_DB)?;
        if writable {
            writer_settings(&conn)?;
        }
        let catalog_id = Self::check_meta(&conn)?;
        let catalog = Self {
            conn,
            path: path.to_path_buf(),
            id: catalog_id,
            writable,
        };
        catalog.rows()?;
        catalog.check_blob_rows()?;
        Ok(catalog)
    }

    fn check_meta(conn: &Connection) -> Result<Uuid, StoreError> {
        let mut stmt = conn.prepare("SELECT id, format, catalog_id FROM meta")?;
        let mut rows = stmt.query([])?;
        let mut found = None;
        while let Some(row) = rows.next()? {
            if found.is_some() {
                return Err(StoreError::File("meta holds more than one row"));
            }
            let id = int_of(row, 0, "meta.id is not an integer")?;
            let format = int_of(row, 1, "meta.format is not an integer")?;
            let catalog_id = blob_of(row, 2, "meta.catalog_id is not a blob")?;
            if id != 1 || format != 5 {
                return Err(StoreError::File("meta row is not id 1, format 5"));
            }
            let catalog_id: Uuid = catalog_id
                .try_into()
                .map_err(|_| StoreError::File("meta.catalog_id is not 16 bytes"))?;
            found = Some(catalog_id);
        }
        found.ok_or(StoreError::File("meta has no row"))
    }

    fn check_blob_rows(&self) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare("SELECT hash, typeof(bytes) FROM blobs")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if blob_of(row, 0, "blobs.hash is not a blob")?.len() != 32 {
                return Err(StoreError::File("blobs.hash is not 32 bytes"));
            }
            let kind: String = row.get(1)?;
            if kind != "blob" {
                return Err(StoreError::File("blobs.bytes is not a blob"));
            }
        }
        Ok(())
    }

    /// Every `log` row in sequence order, with the section 8 type checks.
    ///
    /// # Errors
    /// `File` for a value of the wrong type or a signature that is not 64 bytes.
    pub fn rows(&self) -> Result<Vec<LogRow>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, entry, sig FROM log ORDER BY seq")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let seq = int_of(row, 0, "log.seq is not an integer")?;
            let seq = u64::try_from(seq).map_err(|_| StoreError::File("log.seq is negative"))?;
            let entry = blob_of(row, 1, "log.entry is not a blob")?;
            let sig: [u8; 64] = blob_of(row, 2, "log.sig is not a blob")?
                .try_into()
                .map_err(|_| StoreError::File("log.sig is not 64 bytes"))?;
            out.push(LogRow { seq, entry, sig });
        }
        Ok(out)
    }

    /// # Errors
    /// When SQLite fails or the stored value is not a blob.
    pub fn blob(&self, hash: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT bytes FROM blobs WHERE hash = ?1")?;
        let mut rows = stmt.query(params![&hash[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(blob_of(row, 0, "blobs.bytes is not a blob")?)),
            None => Ok(None),
        }
    }

    /// # Errors
    /// When SQLite fails.
    pub fn blob_hashes(&self) -> Result<Vec<Hash>, StoreError> {
        let mut stmt = self.conn.prepare("SELECT hash FROM blobs")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let hash: Hash = blob_of(row, 0, "blobs.hash is not a blob")?
                .try_into()
                .map_err(|_| StoreError::File("blobs.hash is not 32 bytes"))?;
            out.push(hash);
        }
        Ok(out)
    }

    /// Appends one entry with its blobs, deletes destroyed blobs, in one transaction. The
    /// log must end at `row.seq - 1` when the transaction starts.
    ///
    /// # Errors
    /// `Conflict` when the log moved, `File` when the file is read-only, or SQLite errors.
    pub fn append(&mut self, row: &LogRow, extra: &Append<'_>) -> Result<(), StoreError> {
        if !self.writable {
            return Err(StoreError::File("the catalog file is read-only"));
        }
        let seq = i64::try_from(row.seq).map_err(|_| StoreError::Input("sequence too large"))?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(from) = extra.truncate_from {
            let from = i64::try_from(from).map_err(|_| StoreError::Input("sequence too large"))?;
            tx.execute("DELETE FROM log WHERE seq >= ?1", params![from])?;
        }
        let head: i64 = tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM log", [], |r| r.get(0))?;
        if head != seq - 1 {
            return Err(StoreError::Conflict);
        }
        tx.execute(
            "INSERT INTO log (seq, entry, sig) VALUES (?1, ?2, ?3)",
            params![seq, &row.entry, &row.sig[..]],
        )?;
        for (hash, bytes) in &extra.blobs {
            tx.execute(
                "INSERT INTO blobs (hash, bytes) VALUES (?1, ?2)",
                params![&hash[..], bytes],
            )?;
        }
        for hash in &extra.delete_blobs {
            tx.execute("DELETE FROM blobs WHERE hash = ?1", params![&hash[..]])?;
        }
        tx.commit()?;
        for hash in &extra.delete_blobs {
            if self.blob(hash)?.is_some() {
                return Err(StoreError::File("a destroyed blob is still in the file"));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn catalog_id(&self) -> &Uuid {
        &self.id
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.writable
    }
}
