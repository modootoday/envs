//! The catalog file (section 8): create, open with the required settings, check rows, append.

use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};

use envs_core::op::{Hash, Uuid};
use envs_crypto::v5::entry_hash;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, params};

use crate::error::StoreError;
use crate::platform::{self, FileId};
use crate::schema;

const MAX_LENGTH: i32 = 64 * 1024 * 1024;

/// The `File` reason for a `log` row below sequence 1; the open procedure reclassifies it.
pub(crate) const SEQ_NOT_POSITIVE: &str = "log.seq is not positive";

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
}

/// The log a writer verified, checked again inside the append transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expect {
    /// The verified head; 0 for an empty log.
    pub head_seq: u64,
    pub head_hash: Hash,
    /// `(seq, entry_hash)` of the rows above the head that the user accepted to drop as a
    /// truncation (section 6.1). They are deleted only if they are still exactly these.
    pub rejected: Vec<(u64, Hash)>,
}

#[derive(Debug)]
pub struct Catalog {
    conn: Connection,
    path: PathBuf,
    id: Uuid,
    writable: bool,
}

/// Refuses a file whose header selects WAL: SQLite enters WAL when byte 18 or byte 19 is 2.
/// Returns the identity of the file whose header was read.
pub(crate) fn refuse_wal(path: &Path) -> Result<FileId, StoreError> {
    let mut head = [0u8; 20];
    let mut file = std::fs::File::open(path)?;
    let id = FileId::of(&file.metadata()?);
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
    Ok(id)
}

/// Closes the gap between the header read and the SQLite open: the path must still name the
/// same file, and SQLite must not report WAL before any setting changes the journal mode.
pub(crate) fn same_file_no_wal(
    conn: &Connection,
    path: &Path,
    before: FileId,
) -> Result<(), StoreError> {
    if refuse_wal(path)? != before {
        return Err(StoreError::File("the file changed while it was opened"));
    }
    if pragma_text(conn, "journal_mode")? == "wal" {
        return Err(StoreError::File("the database is in WAL mode"));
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
pub(crate) fn harden(conn: &Connection) -> Result<(), StoreError> {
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
pub(crate) fn writer_settings(conn: &Connection) -> Result<(), StoreError> {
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

fn read_rows(conn: &Connection) -> Result<Vec<LogRow>, StoreError> {
    let mut stmt = conn.prepare("SELECT seq, entry, sig FROM log ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let seq = int_of(row, 0, "log.seq is not an integer")?;
        let seq = u64::try_from(seq)
            .ok()
            .filter(|s| *s >= 1)
            .ok_or(StoreError::File(SEQ_NOT_POSITIVE))?;
        let entry = blob_of(row, 1, "log.entry is not a blob")?;
        let sig: [u8; 64] = blob_of(row, 2, "log.sig is not a blob")?
            .try_into()
            .map_err(|_| StoreError::File("log.sig is not 64 bytes"))?;
        out.push(LogRow { seq, entry, sig });
    }
    Ok(out)
}

/// Inside the append transaction: rows `1..=head_seq` end in `head_hash`, and every row
/// above them is exactly one of the rejected rows the user accepted to drop.
fn check_expected(conn: &Connection, expect: &Expect) -> Result<(), StoreError> {
    let rows = read_rows(conn)?;
    let (kept, above): (Vec<&LogRow>, Vec<&LogRow>) =
        rows.iter().partition(|r| r.seq <= expect.head_seq);
    let count = u64::try_from(kept.len()).unwrap_or(u64::MAX);
    let head_ok = match kept.last() {
        Some(last) => {
            last.seq == expect.head_seq && entry_hash(&last.entry, &last.sig) == expect.head_hash
        }
        None => expect.head_seq == 0,
    };
    let found: Vec<(u64, Hash)> = above
        .iter()
        .map(|r| (r.seq, entry_hash(&r.entry, &r.sig)))
        .collect();
    if count != expect.head_seq || !head_ok || found != expect.rejected {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

impl Catalog {
    /// Creates a new catalog file, mode 0600, with the exact schema and one `meta` row.
    ///
    /// # Errors
    /// When the path exists or SQLite fails.
    pub fn create(path: &Path, catalog_id: &Uuid) -> Result<Self, StoreError> {
        Self::create_identified(path, catalog_id).map(|(catalog, _)| catalog)
    }

    /// As create, with the id of the file made. A failure after the file exists removes it,
    /// unless the path names another file by then.
    pub(crate) fn create_identified(
        path: &Path,
        catalog_id: &Uuid,
    ) -> Result<(Self, FileId), StoreError> {
        let file =
            platform::private_file(OpenOptions::new().write(true).create_new(true)).open(path)?;
        let id = match file.metadata() {
            Ok(meta) => FileId::of(&meta),
            Err(e) => {
                return Err(StoreError::Io(e).after_cleanup(Err(StoreError::File(
                    "the new catalog could not be identified and was left in place",
                ))));
            }
        };
        drop(file);
        match Self::fill(path, catalog_id) {
            Ok(catalog) => Ok((catalog, id)),
            Err(e) => {
                Err(e.after_cleanup(platform::remove_if_same(path, id).map_err(StoreError::Io)))
            }
        }
    }

    fn fill(path: &Path, catalog_id: &Uuid) -> Result<Self, StoreError> {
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
        Self::open_inner(path, false)
    }

    /// Opens a catalog strictly read-only without applying SQLite writer settings.
    ///
    /// # Errors
    /// `File` for anything section 8 refuses.
    pub fn open_read_only(path: &Path) -> Result<Self, StoreError> {
        Self::open_inner(path, true)
    }

    fn open_inner(path: &Path, read_only: bool) -> Result<Self, StoreError> {
        let before = refuse_wal(path)?;
        let (conn, writable) = if read_only {
            (
                Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?,
                false,
            )
        } else {
            let rw = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            );
            match rw {
                Ok(conn) => (conn, true),
                Err(_) => (
                    Connection::open_with_flags(
                        path,
                        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                    )?,
                    false,
                ),
            }
        };
        harden(&conn)?;
        same_file_no_wal(&conn, path, before)?;
        schema::check(&conn)?;
        let writable = !read_only && writable && !conn.is_readonly(rusqlite::MAIN_DB)?;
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
    /// `File` for a value of the wrong type, a sequence below 1 or a signature that is not
    /// 64 bytes.
    pub fn rows(&self) -> Result<Vec<LogRow>, StoreError> {
        read_rows(&self.conn)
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

    /// The highest `log.seq` in the file now, 0 when the log is empty.
    pub(crate) fn max_seq(&self) -> Result<u64, StoreError> {
        let max: Option<i64> = self
            .conn
            .query_row("SELECT MAX(seq) FROM log", [], |r| r.get(0))?;
        Ok(max.and_then(|m| u64::try_from(m).ok()).unwrap_or(0))
    }

    /// How long a statement waits on another connection's lock before it fails with
    /// `SQLITE_BUSY`; 5 seconds unless set.
    ///
    /// # Errors
    /// When SQLite refuses the setting.
    pub fn set_busy_timeout(&self, timeout: std::time::Duration) -> Result<(), StoreError> {
        self.conn.busy_timeout(timeout)?;
        Ok(())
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

    /// Appends one entry with its blobs, deletes destroyed blobs, in one transaction. Inside
    /// it, the log must still be what the writer verified (`expect`); an accepted truncation
    /// deletes exactly the rejected rows it names.
    ///
    /// # Errors
    /// `Conflict` when the log moved, `File` when the file is read-only, or SQLite errors.
    pub fn append(
        &mut self,
        row: &LogRow,
        extra: &Append<'_>,
        expect: &Expect,
    ) -> Result<(), StoreError> {
        if !self.writable {
            return Err(StoreError::File("the catalog file is read-only"));
        }
        if expect.head_seq.checked_add(1) != Some(row.seq) {
            return Err(StoreError::Input(
                "the row does not follow the expected head",
            ));
        }
        let seq = i64::try_from(row.seq).map_err(|_| StoreError::Input("sequence too large"))?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        check_expected(&tx, expect)?;
        if !expect.rejected.is_empty() {
            tx.execute("DELETE FROM log WHERE seq >= ?1", params![seq])?;
        }
        apply_one(&tx, seq, row, extra)?;
        tx.commit()?;
        Ok(())
    }

    /// Appends an ordered non-empty batch of entries with their blobs and deletions in one
    /// atomic `BEGIN IMMEDIATE` transaction after checking `expect`.
    ///
    /// # Errors
    /// `Input` for empty or non-contiguous sequences, `Conflict` when the log moved, `File` when
    /// read-only, or SQLite errors (rolling back every item on failure).
    pub fn append_batch(
        &mut self,
        items: &[(LogRow, Append<'_>)],
        expect: &Expect,
    ) -> Result<(), StoreError> {
        if !self.writable {
            return Err(StoreError::File("the catalog file is read-only"));
        }
        if items.is_empty() {
            return Err(StoreError::Input("the batch is empty"));
        }
        let mut seq_nums = Vec::with_capacity(items.len());
        let mut next_seq = expect
            .head_seq
            .checked_add(1)
            .ok_or(StoreError::Input("sequence overflow"))?;
        for (row, _) in items {
            if row.seq != next_seq {
                return Err(StoreError::Input(
                    "batch row does not follow expected contiguous sequence",
                ));
            }
            seq_nums
                .push(i64::try_from(row.seq).map_err(|_| StoreError::Input("sequence too large"))?);
            next_seq = next_seq
                .checked_add(1)
                .ok_or(StoreError::Input("sequence overflow"))?;
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        check_expected(&tx, expect)?;
        if !expect.rejected.is_empty() {
            tx.execute("DELETE FROM log WHERE seq >= ?1", params![seq_nums[0]])?;
        }
        for ((row, extra), seq) in items.iter().zip(seq_nums) {
            apply_one(&tx, seq, row, extra)?;
        }
        tx.commit()?;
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

fn apply_one(
    tx: &Connection,
    seq: i64,
    row: &LogRow,
    extra: &Append<'_>,
) -> Result<(), StoreError> {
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
        // Checked before commit, so any error here means nothing landed.
        let left: i64 = tx.query_row(
            "SELECT count(*) FROM blobs WHERE hash = ?1",
            params![&hash[..]],
            |r| r.get(0),
        )?;
        if left != 0 {
            return Err(StoreError::File("a destroyed blob is still in the file"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Append, Catalog, Connection, Expect, FileId, LogRow, same_file_no_wal};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "envs-store-unit-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn swapped_path_and_wal_mode_are_refused_after_open() {
        let dir = scratch("toctou");
        let a = dir.join("a.db");
        let b = dir.join("b.db");
        let conn_a = Connection::open(&a).unwrap();
        conn_a.execute_batch("CREATE TABLE t (x INTEGER)").unwrap();
        let conn_b = Connection::open(&b).unwrap();
        conn_b.execute_batch("CREATE TABLE t (x INTEGER)").unwrap();
        let id_a = FileId::of(&std::fs::metadata(&a).unwrap());
        assert!(same_file_no_wal(&conn_a, &a, id_a).is_ok());
        // Only Unix exposes a file identity; elsewhere the header and WAL checks remain.
        #[cfg(unix)]
        assert!(same_file_no_wal(&conn_b, &b, id_a).is_err());
        let mode: String = conn_a
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        assert!(same_file_no_wal(&conn_a, &a, id_a).is_err());
        drop((conn_a, conn_b));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_batch_rolls_back_atomically_on_second_item_error() {
        let dir = scratch("batch-rollback");
        let db = dir.join("cat.sqlite");
        let cat_id = [0x77u8; 16];
        let mut catalog = Catalog::create(&db, &cat_id).unwrap();
        let h1 = [0x11u8; 32];
        let r1 = LogRow {
            seq: 1,
            entry: b"entry-1".to_vec(),
            sig: [0x21u8; 64],
        };
        let r2 = LogRow {
            seq: 2,
            entry: b"entry-2".to_vec(),
            sig: [0x22u8; 64],
        };
        let mut a1 = Append::default();
        a1.blobs.push((h1, b"blob-one"));
        let mut a2 = Append::default();
        a2.blobs.push((h1, b"duplicate-hash-fails-pk"));
        let err = catalog.append_batch(&[(r1, a1), (r2, a2)], &Expect::default());
        assert!(err.is_err());
        assert_eq!(catalog.rows().unwrap(), []);
        assert!(catalog.blob(&h1).unwrap().is_none());
        drop(catalog);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
