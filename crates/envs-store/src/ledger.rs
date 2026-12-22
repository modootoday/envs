//! Local push-ledger storage (`push_ledger`) and drift reporting against catalog metadata.
//!
//! Per `docs/format/catalog-v5.md` section 8, derived and local operational tables live in a
//! separate local-state SQLite database rather than inside the immutable 3-table catalog file.
//! Only secret names, monotonic version IDs, and keyed digests are stored; never secret values.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, OpenOptions};
use std::path::Path;

use envs_core::rules::{valid_seq, valid_time};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};

use crate::error::StoreError;
use crate::file::{harden, refuse_wal, same_file_no_wal, writer_settings};
use crate::platform::{self, FileId};

const MAX_TEXT_FIELD_LEN: usize = 512;

pub(crate) const PUSH_LEDGER_SQL: &str = "CREATE TABLE push_ledger (id INTEGER PRIMARY KEY, target_id TEXT NOT NULL, connector_name TEXT NOT NULL, connector_digest TEXT NOT NULL, scope TEXT NOT NULL, secret_name TEXT NOT NULL, version_id INTEGER NOT NULL, keyed_digest TEXT NOT NULL, pushed_at TEXT NOT NULL) STRICT";
pub(crate) const PUSH_LEDGER_INDEX_SQL: &str =
    "CREATE INDEX idx_push_ledger_lookup ON push_ledger (target_id, scope, secret_name, id DESC)";

/// One recorded secret push to an external target or local destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushLedgerEntry {
    pub target_id: String,
    pub connector_name: String,
    pub connector_digest: String,
    pub scope: String,
    pub secret_name: String,
    pub version_id: u64,
    pub keyed_digest: String,
    pub pushed_at: String,
}

/// Metadata summary of a secret currently active in the catalog (no plaintext).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogEntryRef {
    pub secret_name: String,
    pub version_id: u64,
    pub keyed_digest: String,
}

/// Drift classification comparing current catalog metadata with the latest ledger row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftKind {
    InSync,
    Stale,
    Missing,
    Extra,
}

impl DriftKind {
    /// Stable lowercase status label rendered in CLI and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in-sync",
            Self::Stale => "stale",
            Self::Missing => "missing",
            Self::Extra => "extra",
        }
    }
}

/// Per-secret drift comparison entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftEntry {
    pub secret_name: String,
    pub kind: DriftKind,
    pub catalog_version: Option<u64>,
    pub ledger_version: Option<u64>,
    pub pushed_at: Option<String>,
}

/// Sorted drift report for a `(target_id, scope)` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftReport {
    pub target_id: String,
    pub scope: String,
    pub entries: Vec<DriftEntry>,
}

impl DriftReport {
    #[must_use]
    pub fn in_sync_count(&self) -> usize {
        self.count_kind(DriftKind::InSync)
    }

    #[must_use]
    pub fn stale_count(&self) -> usize {
        self.count_kind(DriftKind::Stale)
    }

    #[must_use]
    pub fn missing_count(&self) -> usize {
        self.count_kind(DriftKind::Missing)
    }

    #[must_use]
    pub fn extra_count(&self) -> usize {
        self.count_kind(DriftKind::Extra)
    }

    #[must_use]
    pub fn has_drift(&self) -> bool {
        self.entries
            .iter()
            .any(|e| !matches!(e.kind, DriftKind::InSync))
    }

    fn count_kind(&self, kind: DriftKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }
}

/// Summary of one target scope stored in [`PushLedger`], containing metadata only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTargetSummary {
    pub target_id: String,
    pub connector_name: String,
    pub scope: String,
    pub key_count: usize,
    pub last_pushed_at: String,
}

/// Hardened local SQLite store recording connector pushes without storing secret plaintext.
#[derive(Debug)]
pub struct PushLedger {
    conn: Connection,
}

impl PushLedger {
    /// Opens an existing local push-ledger database or creates one at `path` with `0600` mode.
    ///
    /// # Errors
    /// Returns [`StoreError::File`] on WAL mode or schema tampering, or [`StoreError::Io`] /
    /// [`StoreError::Sqlite`] if creating or opening fails.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if std::fs::symlink_metadata(path).is_err() {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let mut builder = DirBuilder::new();
                platform::private_dir(&mut builder);
                builder.recursive(true);
                builder.create(parent)?;
            }

            match platform::private_file(OpenOptions::new().write(true).create_new(true)).open(path)
            {
                Ok(file) => {
                    let id = FileId::of(&file.metadata()?);
                    drop(file);
                    return match Self::init_file(path, id) {
                        Ok(ledger) => Ok(ledger),
                        Err(err) => Err(err.after_cleanup(
                            platform::remove_if_same(path, id).map_err(StoreError::Io),
                        )),
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(StoreError::Io(e)),
            }
        }

        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(StoreError::File("push_ledger path must be a regular file"));
        }
        if platform::open_to_others(&meta) {
            return Err(StoreError::File("push_ledger is open to group or other"));
        }
        let expected_id = FileId::of(&meta);

        let before = refuse_wal(path)?;
        if before != expected_id {
            return Err(StoreError::File("push_ledger path changed while opening"));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        harden(&conn)?;
        same_file_no_wal(&conn, path, before)?;
        writer_settings(&conn)?;
        check_ledger_schema(&conn)?;
        Ok(Self { conn })
    }

    /// Creates a hardened in-memory push ledger for tests and ephemeral dry-runs.
    ///
    /// # Errors
    /// Returns [`StoreError::Sqlite`] if SQLite initialization fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let mut conn = Connection::open_in_memory()?;
        harden(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(PUSH_LEDGER_SQL, [])?;
        tx.execute(PUSH_LEDGER_INDEX_SQL, [])?;
        tx.commit()?;
        check_ledger_schema(&conn)?;
        Ok(Self { conn })
    }

    fn init_file(path: &Path, expected_id: FileId) -> Result<Self, StoreError> {
        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        harden(&conn)?;
        same_file_no_wal(&conn, path, expected_id)?;
        writer_settings(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(PUSH_LEDGER_SQL, [])?;
        tx.execute(PUSH_LEDGER_INDEX_SQL, [])?;
        tx.commit()?;
        check_ledger_schema(&conn)?;
        Ok(Self { conn })
    }

    /// Appends push records atomically in a single immediate transaction.
    ///
    /// # Errors
    /// Returns [`StoreError::Input`] if any entry has malformed fields or invalid timestamps/digests.
    pub fn record_push(&mut self, entries: &[PushLedgerEntry]) -> Result<(), StoreError> {
        for entry in entries {
            validate_ledger_entry(entry)?;
        }
        if entries.is_empty() {
            return Ok(());
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO push_ledger (
                    target_id, connector_name, connector_digest, scope,
                    secret_name, version_id, keyed_digest, pushed_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for entry in entries {
                let version_i64 = i64::try_from(entry.version_id)
                    .map_err(|_| StoreError::Input("version_id out of integer range"))?;
                stmt.execute(params![
                    entry.target_id,
                    entry.connector_name,
                    entry.connector_digest,
                    entry.scope,
                    entry.secret_name,
                    version_i64,
                    entry.keyed_digest,
                    entry.pushed_at,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns the newest recorded push entry per `secret_name` for `(target_id, scope)`.
    ///
    /// # Errors
    /// Returns [`StoreError::Input`] if `target_id` or `scope` is invalid, or [`StoreError::File`]
    /// if stored rows violate integer bounds.
    pub fn latest_for_target(
        &self,
        target_id: &str,
        scope: &str,
    ) -> Result<BTreeMap<String, PushLedgerEntry>, StoreError> {
        validate_text_field(target_id, "target_id")?;
        validate_text_field(scope, "scope")?;

        let mut stmt = self.conn.prepare(
            "SELECT l.target_id, l.connector_name, l.connector_digest, l.scope,
                    l.secret_name, l.version_id, l.keyed_digest, l.pushed_at
             FROM push_ledger l
             WHERE l.id IN (
                 SELECT MAX(id)
                 FROM push_ledger
                 WHERE target_id = ?1 AND scope = ?2
                 GROUP BY secret_name
             )
             ORDER BY l.secret_name ASC",
        )?;

        let mut rows = stmt.query(params![target_id, scope])?;
        let mut latest = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let version_raw: i64 = row.get(5)?;
            let version_id = u64::try_from(version_raw)
                .ok()
                .filter(|v| valid_seq(*v))
                .ok_or(StoreError::File("push_ledger.version_id out of range"))?;
            let entry = PushLedgerEntry {
                target_id: row.get(0)?,
                connector_name: row.get(1)?,
                connector_digest: row.get(2)?,
                scope: row.get(3)?,
                secret_name: row.get(4)?,
                version_id,
                keyed_digest: row.get(6)?,
                pushed_at: row.get(7)?,
            };
            latest.insert(entry.secret_name.clone(), entry);
        }
        Ok(latest)
    }

    /// Compares `current` catalog entries against the latest ledger rows for `(target_id, scope)`.
    ///
    /// # Errors
    /// Returns [`StoreError::Input`] if `target_id`, `scope`, or `current` entries are invalid or
    /// contain duplicate `secret_name`s.
    pub fn drift(
        &self,
        target_id: &str,
        scope: &str,
        current: &[CatalogEntryRef],
    ) -> Result<DriftReport, StoreError> {
        let mut current_map = BTreeMap::new();
        for item in current {
            validate_text_field(&item.secret_name, "secret_name")?;
            validate_text_field(&item.keyed_digest, "keyed_digest")?;
            if !valid_seq(item.version_id) {
                return Err(StoreError::Input("catalog version_id out of range"));
            }
            if current_map.insert(item.secret_name.clone(), item).is_some() {
                return Err(StoreError::Input("duplicate secret_name in catalog slice"));
            }
        }

        let ledger_map = self.latest_for_target(target_id, scope)?;

        let mut all_names = BTreeSet::new();
        for name in current_map.keys() {
            all_names.insert(name.as_str());
        }
        for name in ledger_map.keys() {
            all_names.insert(name.as_str());
        }

        let mut entries = Vec::with_capacity(all_names.len());
        for name in all_names {
            match (current_map.get(name), ledger_map.get(name)) {
                (Some(cur), Some(led)) => {
                    let kind = if cur.version_id == led.version_id
                        && cur.keyed_digest == led.keyed_digest
                    {
                        DriftKind::InSync
                    } else {
                        DriftKind::Stale
                    };
                    entries.push(DriftEntry {
                        secret_name: name.to_owned(),
                        kind,
                        catalog_version: Some(cur.version_id),
                        ledger_version: Some(led.version_id),
                        pushed_at: Some(led.pushed_at.clone()),
                    });
                }
                (Some(cur), None) => entries.push(DriftEntry {
                    secret_name: name.to_owned(),
                    kind: DriftKind::Missing,
                    catalog_version: Some(cur.version_id),
                    ledger_version: None,
                    pushed_at: None,
                }),
                (None, Some(led)) => entries.push(DriftEntry {
                    secret_name: name.to_owned(),
                    kind: DriftKind::Extra,
                    catalog_version: None,
                    ledger_version: Some(led.version_id),
                    pushed_at: Some(led.pushed_at.clone()),
                }),
                (None, None) => unreachable!(),
            }
        }

        Ok(DriftReport {
            target_id: target_id.to_owned(),
            scope: scope.to_owned(),
            entries,
        })
    }

    /// Summarizes all recorded push targets by `(target_id, connector_name, scope)`.
    ///
    /// # Errors
    /// Returns [`StoreError::Sqlite`] or [`StoreError::File`] if stored rows are malformed.
    pub fn summarize_targets(&self) -> Result<Vec<PushTargetSummary>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, connector_name, scope, COUNT(DISTINCT secret_name), MAX(pushed_at)
             FROM push_ledger
             GROUP BY target_id, connector_name, scope
             ORDER BY target_id ASC, scope ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let count_raw: i64 = row.get(3)?;
            let key_count = usize::try_from(count_raw)
                .map_err(|_| StoreError::File("push_ledger count out of range"))?;
            out.push(PushTargetSummary {
                target_id: row.get(0)?,
                connector_name: row.get(1)?,
                scope: row.get(2)?,
                key_count,
                last_pushed_at: row.get(4)?,
            });
        }
        Ok(out)
    }
}

fn check_ledger_schema(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema")?;
    let mut rows = stmt.query([])?;
    let mut seen_table = false;
    let mut seen_index = false;
    let mut count = 0usize;

    while let Some(row) = rows.next()? {
        count += 1;
        let text = |i: usize| -> Result<Option<String>, StoreError> {
            match row.get_ref(i)? {
                ValueRef::Text(t) => Ok(Some(String::from_utf8_lossy(t).into_owned())),
                ValueRef::Null => Ok(None),
                _ => Err(StoreError::File("sqlite_schema holds a non-text value")),
            }
        };
        let (kind, name, table, sql) = (text(0)?, text(1)?, text(2)?, text(3)?);
        if kind.as_deref() == Some("table")
            && name.as_deref() == Some("push_ledger")
            && table.as_deref() == Some("push_ledger")
            && sql.as_deref() == Some(PUSH_LEDGER_SQL)
            && !seen_table
        {
            seen_table = true;
        } else if kind.as_deref() == Some("index")
            && name.as_deref() == Some("idx_push_ledger_lookup")
            && table.as_deref() == Some("push_ledger")
            && sql.as_deref() == Some(PUSH_LEDGER_INDEX_SQL)
            && !seen_index
        {
            seen_index = true;
        } else {
            return Err(StoreError::File("unexpected row in push_ledger schema"));
        }
    }

    if count != 2 || !seen_table || !seen_index {
        return Err(StoreError::File("push_ledger schema mismatch"));
    }
    Ok(())
}

fn validate_ledger_entry(entry: &PushLedgerEntry) -> Result<(), StoreError> {
    validate_text_field(&entry.target_id, "target_id")?;
    validate_text_field(&entry.connector_name, "connector_name")?;
    validate_sha256_digest(&entry.connector_digest)?;
    validate_text_field(&entry.scope, "scope")?;
    validate_text_field(&entry.secret_name, "secret_name")?;
    validate_text_field(&entry.keyed_digest, "keyed_digest")?;
    if !valid_seq(entry.version_id) {
        return Err(StoreError::Input("push_ledger version_id out of range"));
    }
    if !valid_time(&entry.pushed_at) {
        return Err(StoreError::Input(
            "push_ledger pushed_at is not UTC RFC3339",
        ));
    }
    Ok(())
}

fn validate_text_field(val: &str, _field: &'static str) -> Result<(), StoreError> {
    if val.is_empty()
        || val.len() > MAX_TEXT_FIELD_LEN
        || val.as_bytes().contains(&0)
        || val.chars().any(char::is_control)
    {
        return Err(StoreError::Input("push_ledger text field invalid"));
    }
    Ok(())
}

fn validate_sha256_digest(digest: &str) -> Result<(), StoreError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(StoreError::Input(
            "connector_digest must start with sha256:",
        ));
    };
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(StoreError::Input(
            "connector_digest must be 64 lowercase hex digits",
        ));
    }
    Ok(())
}
