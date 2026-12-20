//! SQLite control-plane and isolated per-catalog storage (`<data_root>/v2/`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use envs_core::op::{Entry, Hash, Op, Role, State, Uuid, decode_entry};
use envs_core::rules::valid_sealed_len;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::entry_hash;
use envs_store::file::{Append, Catalog, Expect, LogRow};
use envs_store::{CatalogState, ReplayError, StoreError, replay};

use crate::error::{ServerError, format_utc_rfc3339_ms, now_utc_ms};
use crate::nonce::NonceStore;
use crate::protocol::{decode_lower_hex_fixed, parse_timestamp_rfc3339_ms, parse_uuidv7_strict};

const SQLITE_MAX_LENGTH: i32 = 64 * 1024 * 1024;
const MAX_STATE_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
const MAX_BATCH_ENTRIES: usize = 500;
const CONTROL_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS catalogs (
    catalog_id TEXT PRIMARY KEY,
    genesis_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    entitled_until TEXT,
    team_sharing INTEGER NOT NULL DEFAULT 0,
    sync_paused INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS nonces (
    signer_fp TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (signer_fp, nonce)
);
CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(expires_at_ms);
CREATE TABLE IF NOT EXISTS schedules (
    catalog_id TEXT NOT NULL,
    set_id TEXT NOT NULL,
    interval_days INTEGER NOT NULL,
    warn_days INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (catalog_id, set_id)
);
CREATE TABLE IF NOT EXISTS oidc_bindings (
    binding_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'generic',
    issuer TEXT NOT NULL,
    subject TEXT,
    claims_json TEXT NOT NULL,
    set_scope_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhooks (
    webhook_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL,
    url TEXT NOT NULL,
    events_json TEXT NOT NULL,
    secret_enc BLOB NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    catalog_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT,
    status_code INTEGER NOT NULL
);
";

/// Stored entitlement and registration metadata for one hosted or standalone catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogControlRow {
    pub catalog_id: String,
    pub genesis_hash: String,
    pub entitled_until: Option<String>,
    pub team_sharing: bool,
    pub sync_paused: bool,
}

/// Optional hosted billing lease assertion attached by a trusted reverse proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntitlementLease {
    pub entitled_until: Option<String>,
    pub team_sharing: bool,
    pub sync_paused: bool,
}

/// Wire payload representing one signed entry submitted to `/v2/catalogs` or `/entries`.
#[derive(Debug, Clone)]
pub struct IncomingEntry {
    pub entry_b64: String,
    pub signature: String,
}

/// Wire payload representing one sealed blob referenced by `entries`.
#[derive(Debug, Clone)]
pub struct IncomingBlob {
    pub sha256: String,
    pub bytes_b64: String,
}

/// Result returned from genesis registration (`POST /v2/catalogs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOutcome {
    pub created: bool,
    pub catalog_id: String,
    pub genesis_hash: [u8; 32],
    pub head_seq: u64,
    pub head_hash: [u8; 32],
}

/// Server-owned SQLite control database at `<data_root>/v2/control.sqlite`.
#[derive(Debug)]
pub struct ControlDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl ControlDb {
    /// Opens or initializes `<data_root>/v2/control.sqlite` with strict permissions and settings.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if directory creation or SQLite initialization fails.
    pub fn open(data_root: &Path) -> Result<Self, ServerError> {
        let v2_dir = data_root.join("v2");
        ensure_private_dir(&v2_dir)?;
        ensure_private_dir(&v2_dir.join("catalogs"))?;
        let db_path = v2_dir.join("control.sqlite");
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| ServerError::Internal(format!("open control.sqlite: {e}")))?;
        restrict_file_mode(&db_path)?;
        harden_control_conn(&conn)?;
        conn.execute_batch(CONTROL_SCHEMA_SQL)
            .map_err(|e| ServerError::Internal(format!("init control schema: {e}")))?;
        migrate_control_schema(&conn)?;
        Ok(Self {
            path: db_path,
            conn: Mutex::new(conn),
        })
    }

    /// Loads active durable nonces expiring strictly after `now_ms`.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` when querying SQLite fails.
    pub fn load_active_nonces(
        &self,
        now_ms: i64,
    ) -> Result<Vec<(String, String, i64)>, ServerError> {
        let guard = self.lock_conn()?;
        let _ = guard.execute(
            "DELETE FROM nonces WHERE expires_at_ms <= ?1",
            params![now_ms],
        );
        let mut stmt = guard
            .prepare("SELECT signer_fp, nonce, expires_at_ms FROM nonces WHERE expires_at_ms > ?1")
            .map_err(|e| ServerError::Internal(format!("prepare load_active_nonces: {e}")))?;
        let mut rows = stmt
            .query(params![now_ms])
            .map_err(|e| ServerError::Internal(format!("query nonces: {e}")))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| ServerError::Internal(format!("iterate nonces: {e}")))?
        {
            let fp: String = r
                .get(0)
                .map_err(|e| ServerError::Internal(format!("read nonce fp: {e}")))?;
            let nonce: String = r
                .get(1)
                .map_err(|e| ServerError::Internal(format!("read nonce value: {e}")))?;
            let exp: i64 = r
                .get(2)
                .map_err(|e| ServerError::Internal(format!("read nonce exp: {e}")))?;
            out.push((fp, nonce, exp));
        }
        Ok(out)
    }

    /// Inserts a durable nonce row, returning `Ok(false)` if an unexpired duplicate exists.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if SQLite fails.
    pub fn insert_durable_nonce(
        &self,
        signer_fp: &str,
        nonce: &str,
        expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<bool, ServerError> {
        let guard = self.lock_conn()?;
        guard
            .execute(
                "DELETE FROM nonces WHERE expires_at_ms <= ?1",
                params![now_ms],
            )
            .map_err(|e| ServerError::Internal(format!("prune nonces: {e}")))?;
        let changed = guard
            .execute(
                "INSERT OR IGNORE INTO nonces (signer_fp, nonce, expires_at_ms) VALUES (?1, ?2, ?3)",
                params![signer_fp, nonce, expires_at_ms],
            )
            .map_err(|e| ServerError::Internal(format!("insert durable nonce: {e}")))?;
        Ok(changed == 1)
    }

    /// Records a newly created catalog or verifies idempotent match on retry.
    ///
    /// # Errors
    /// Returns `409 already_exists` if the catalog ID already exists with a different `genesis_hash`.
    pub fn register_catalog(
        &self,
        catalog_id: &str,
        genesis_hash_hex: &str,
        lease: Option<&EntitlementLease>,
    ) -> Result<(), ServerError> {
        let now = format_utc_rfc3339_ms(now_utc_ms()?)?;
        let guard = self.lock_conn()?;
        let existing: Option<String> = guard
            .query_row(
                "SELECT genesis_hash FROM catalogs WHERE catalog_id = ?1",
                params![catalog_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ServerError::Internal(format!("query catalog control: {e}")))?;
        if let Some(prev) = existing {
            if prev != genesis_hash_hex {
                return Err(ServerError::Conflict {
                    code: "already_exists",
                    message: "catalog_id already registered with a different genesis_hash".into(),
                    receipt: None,
                });
            }
            return Ok(());
        }
        let (entitled_until, team_sharing, sync_paused) = match lease {
            Some(l) => (
                l.entitled_until.as_deref(),
                i64::from(l.team_sharing),
                i64::from(l.sync_paused),
            ),
            None => (None, 0, 0),
        };
        guard
            .execute(
                "INSERT INTO catalogs (catalog_id, genesis_hash, created_at, entitled_until, team_sharing, sync_paused)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![catalog_id, genesis_hash_hex, now, entitled_until, team_sharing, sync_paused],
            )
            .map_err(|e| ServerError::Internal(format!("insert catalog control: {e}")))?;
        Ok(())
    }

    /// Updates entitlement lease state for an existing catalog (`POST /v2/entitlements/refresh`).
    ///
    /// # Errors
    /// Returns `ServerError::NotFound` if `catalog_id` is absent or `InvalidTimestamp` on bad date.
    pub fn update_entitlement(
        &self,
        catalog_id: &str,
        lease: &EntitlementLease,
    ) -> Result<(), ServerError> {
        let _ = parse_uuidv7_strict(catalog_id)?;
        if let Some(ts) = &lease.entitled_until {
            let _ = parse_timestamp_rfc3339_ms(ts)?;
        }
        let guard = self.lock_conn()?;
        let changed = guard
            .execute(
                "UPDATE catalogs SET entitled_until = ?2, team_sharing = ?3, sync_paused = ?4 WHERE catalog_id = ?1",
                params![
                    catalog_id,
                    lease.entitled_until.as_deref(),
                    i64::from(lease.team_sharing),
                    i64::from(lease.sync_paused),
                ],
            )
            .map_err(|e| ServerError::Internal(format!("update entitlement: {e}")))?;
        if changed == 0 {
            return Err(ServerError::NotFound);
        }
        Ok(())
    }

    /// Verifies that writes are not paused for `catalog_id` (`402 sync_paused`).
    ///
    /// # Errors
    /// Returns `ServerError::PaymentRequired` when paused or lease expired.
    pub fn ensure_writes_allowed(&self, catalog_id: &str, now_ms: i64) -> Result<(), ServerError> {
        let guard = self.lock_conn()?;
        let row: Option<(Option<String>, i64)> = guard
            .query_row(
                "SELECT entitled_until, sync_paused FROM catalogs WHERE catalog_id = ?1",
                params![catalog_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| ServerError::Internal(format!("check entitlement: {e}")))?;
        let Some((entitled_until, paused_flag)) = row else {
            return Err(ServerError::ServiceUnavailable {
                code: "service_unavailable",
                message: "catalog entitlement record missing".into(),
                retry_after_secs: Some(5),
            });
        };
        if paused_flag != 0 {
            return Err(ServerError::PaymentRequired {
                message: "catalog write sync is paused pending active entitlement".into(),
            });
        }
        if let Some(ts) = entitled_until {
            let exp_ms = parse_timestamp_rfc3339_ms(&ts).map_err(|_| {
                ServerError::Internal("corrupt entitled_until in control.sqlite".into())
            })?;
            if now_ms > exp_ms {
                return Err(ServerError::PaymentRequired {
                    message: "catalog entitlement lease expired; write sync paused".into(),
                });
            }
        }
        Ok(())
    }

    /// Reads catalog entitlement/control metadata row, if present.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` on SQLite failure.
    pub fn catalog_control(
        &self,
        catalog_id: &str,
    ) -> Result<Option<CatalogControlRow>, ServerError> {
        let guard = self.lock_conn()?;
        guard
            .query_row(
                "SELECT catalog_id, genesis_hash, entitled_until, team_sharing, sync_paused FROM catalogs WHERE catalog_id = ?1",
                params![catalog_id],
                |r| {
                    Ok(CatalogControlRow {
                        catalog_id: r.get(0)?,
                        genesis_hash: r.get(1)?,
                        entitled_until: r.get(2)?,
                        team_sharing: r.get::<_, i64>(3)? != 0,
                        sync_paused: r.get::<_, i64>(4)? != 0,
                    })
                },
            )
            .optional()
            .map_err(|e| ServerError::Internal(format!("query catalog control row: {e}")))
    }

    /// Exports a consistent single-file snapshot of `control.sqlite` using `VACUUM INTO`.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` on SQLite, size-cap, or I/O failure.
    pub fn snapshot_bytes(&self) -> Result<Vec<u8>, ServerError> {
        let guard = self.lock_conn()?;
        snapshot_control_with_guard(&self.path, &guard)
    }

    pub(crate) fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, ServerError>,
    ) -> Result<T, ServerError> {
        let guard = self.lock_conn()?;
        f(&guard)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ServerError> {
        self.conn
            .lock()
            .map_err(|_| ServerError::Internal("control.sqlite mutex poisoned".into()))
    }
}

/// Cached open `envs-store::Catalog` handle paired with its verified `CatalogState`.
#[derive(Debug)]
pub struct LoadedCatalog {
    pub catalog: Catalog,
    pub state: CatalogState,
}

/// Result of reading a verified catalog SQLite file for snapshot sync.
#[derive(Debug, Clone)]
pub struct CatalogSnapshot {
    pub head_seq: u64,
    pub head_hash: [u8; 32],
    pub bytes: Vec<u8>,
}

/// Thread-safe handle to a loaded (or temporarily swapping) catalog database.
#[derive(Debug)]
pub struct CatalogHandle {
    inner: Mutex<Option<LoadedCatalog>>,
}

/// Exclusive guard over a loaded catalog entry.
#[derive(Debug)]
pub struct CatalogGuard<'a> {
    guard: std::sync::MutexGuard<'a, Option<LoadedCatalog>>,
}

impl std::ops::Deref for CatalogGuard<'_> {
    type Target = LoadedCatalog;

    fn deref(&self) -> &Self::Target {
        self.guard
            .as_ref()
            .expect("CatalogGuard always holds a loaded catalog")
    }
}

impl std::ops::DerefMut for CatalogGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard
            .as_mut()
            .expect("CatalogGuard always holds a loaded catalog")
    }
}

impl CatalogHandle {
    fn new(loaded: LoadedCatalog) -> Self {
        Self {
            inner: Mutex::new(Some(loaded)),
        }
    }

    fn empty() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    /// Acquires exclusive access to the loaded catalog.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if poisoned or unloaded.
    pub fn lock(&self) -> Result<CatalogGuard<'_>, ServerError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| ServerError::Internal("catalog mutex poisoned".into()))?;
        if guard.is_none() {
            return Err(ServerError::Internal(
                "catalog handle is not currently loaded".into(),
            ));
        }
        Ok(CatalogGuard { guard })
    }

    fn lock_raw(&self) -> Result<std::sync::MutexGuard<'_, Option<LoadedCatalog>>, ServerError> {
        self.inner
            .lock()
            .map_err(|_| ServerError::Internal("catalog mutex poisoned".into()))
    }
}

/// Pool managing isolated per-catalog databases under `<data_root>/v2/catalogs/<id>.sqlite`.
#[derive(Debug)]
pub struct CatalogPool {
    catalogs_dir: PathBuf,
    pool: Mutex<HashMap<String, Arc<CatalogHandle>>>,
}

impl CatalogPool {
    /// Creates a catalog pool rooted at `<data_root>/v2/catalogs`.
    #[must_use]
    pub fn new(data_root: &Path) -> Self {
        Self {
            catalogs_dir: data_root.join("v2").join("catalogs"),
            pool: Mutex::new(HashMap::new()),
        }
    }

    /// Validates `catalog_id` as strict canonical `UUIDv7` and resolves its SQLite path.
    fn resolve_path(&self, catalog_id: &str) -> Result<(Uuid, PathBuf), ServerError> {
        let uuid = parse_uuidv7_strict(catalog_id)?;
        Ok((uuid, self.catalogs_dir.join(format!("{catalog_id}.sqlite"))))
    }

    /// Opens or retrieves a cached `CatalogHandle` by canonical `UUIDv7` string.
    ///
    /// # Errors
    /// Returns `ServerError::NotFound` if the database file does not exist.
    pub fn get_or_load(&self, catalog_id: &str) -> Result<Arc<CatalogHandle>, ServerError> {
        let (uuid, db_path) = self.resolve_path(catalog_id)?;
        {
            let guard = self.lock_pool()?;
            if let Some(entry) = guard.get(catalog_id) {
                return Ok(Arc::clone(entry));
            }
        }
        if !db_path.exists() {
            return Err(ServerError::NotFound);
        }
        let catalog = Catalog::open(&db_path).map_err(map_store_error)?;
        catalog
            .set_busy_timeout(Duration::from_secs(5))
            .map_err(map_store_error)?;
        let rows = catalog.rows().map_err(map_store_error)?;
        let state = replay(&uuid, &rows).map_err(|e| map_replay_error(&e))?;
        let arc = Arc::new(CatalogHandle::new(LoadedCatalog { catalog, state }));
        let mut guard = self.lock_pool()?;
        let entry = guard
            .entry(catalog_id.to_owned())
            .or_insert_with(|| Arc::clone(&arc));
        Ok(Arc::clone(entry))
    }

    /// Decodes a submitted genesis entry, verifies its Ed25519 signature and fingerprint against
    /// `expected_signer_fp`, initializes the catalog database if new, and returns its state.
    ///
    /// # Errors
    /// Returns `400`, `401`, `403`, or `409` on malformed genesis, signer mismatch, or conflict.
    pub fn decode_genesis_entry(
        catalog_id: &str,
        incoming: &IncomingEntry,
    ) -> Result<(Uuid, LogRow, Entry, [u8; 32], Hash), ServerError> {
        let uuid = parse_uuidv7_strict(catalog_id)?;
        let row = decode_log_row(1, incoming)?;
        let parsed = decode_entry(&row.entry).map_err(|e| ServerError::BadRequest {
            code: "invalid_cbor",
            message: e.to_string(),
        })?;
        if parsed.seq != 1 || parsed.catalog_id != uuid {
            return Err(ServerError::BadRequest {
                code: "invalid_genesis",
                message: "genesis entry seq must be 1 and match catalog_id".into(),
            });
        }
        let Some(Op::Genesis { ed25519, .. }) = parsed.ops.first() else {
            return Err(ServerError::BadRequest {
                code: "invalid_genesis",
                message: "genesis entry must start with Op::Genesis".into(),
            });
        };
        let ed_pub = *ed25519;
        let state = replay(&uuid, std::slice::from_ref(&row)).map_err(|e| map_replay_error(&e))?;
        Ok((uuid, row, parsed, ed_pub, state.head_hash()))
    }

    /// Persists a verified genesis entry to `<data_root>/v2/catalogs/<id>.sqlite` and `ControlDb`.
    ///
    /// # Errors
    /// Returns `409 already_exists` if a different genesis already exists for `catalog_id`.
    pub fn create_catalog(
        &self,
        control_db: &ControlDb,
        catalog_id: &str,
        row: &LogRow,
        lease: Option<&EntitlementLease>,
    ) -> Result<CreateOutcome, ServerError> {
        let (uuid, db_path) = self.resolve_path(catalog_id)?;
        let submitted_hash = entry_hash(&row.entry, &row.sig);
        let state = replay(&uuid, std::slice::from_ref(row)).map_err(|e| map_replay_error(&e))?;

        let mut pool_guard = self.lock_pool()?;
        if let Some(existing) = pool_guard.get(catalog_id) {
            let loaded = existing.lock()?;
            return idempotent_or_conflict(&loaded.state, catalog_id, submitted_hash);
        }
        if db_path.exists() {
            let catalog = Catalog::open(&db_path).map_err(map_store_error)?;
            let rows = catalog.rows().map_err(map_store_error)?;
            let existing_state = replay(&uuid, &rows).map_err(|e| map_replay_error(&e))?;
            let outcome = idempotent_or_conflict(&existing_state, catalog_id, submitted_hash)?;
            control_db.register_catalog(
                catalog_id,
                &hex_lower(&existing_state.genesis_hash),
                lease,
            )?;
            pool_guard.insert(
                catalog_id.to_owned(),
                Arc::new(CatalogHandle::new(LoadedCatalog {
                    catalog,
                    state: existing_state,
                })),
            );
            return Ok(outcome);
        }

        let mut catalog = Catalog::create(&db_path, &uuid).map_err(map_store_error)?;
        catalog
            .set_busy_timeout(Duration::from_secs(5))
            .map_err(map_store_error)?;
        if let Err(err) = catalog.append(row, &Append::default(), &Expect::default()) {
            drop(catalog);
            let _ = fs::remove_file(&db_path);
            return Err(map_store_error(err));
        }
        if let Err(err) =
            control_db.register_catalog(catalog_id, &hex_lower(&state.genesis_hash), lease)
        {
            drop(catalog);
            let _ = fs::remove_file(&db_path);
            return Err(err);
        }
        let outcome = CreateOutcome {
            created: true,
            catalog_id: catalog_id.to_owned(),
            genesis_hash: state.genesis_hash,
            head_seq: state.head_seq(),
            head_hash: state.head_hash(),
        };
        pool_guard.insert(
            catalog_id.to_owned(),
            Arc::new(CatalogHandle::new(LoadedCatalog { catalog, state })),
        );
        Ok(outcome)
    }

    fn lock_pool(&self) -> Result<MutexGuardPool<'_>, ServerError> {
        self.pool
            .lock()
            .map_err(|_| ServerError::Internal("catalog pool mutex poisoned".into()))
    }
}

type MutexGuardPool<'a> = std::sync::MutexGuard<'a, HashMap<String, Arc<CatalogHandle>>>;

/// Validates `entries` incrementally against `loaded.state` via `replay::apply`, checks all sealed
/// blobs (`ENVC` v2 + SHA-256 + no duplicates + zero orphans + same-entry put+destroy skip), and
/// commits atomically via `Catalog::append_batch` before updating `loaded.state`.
///
/// # Errors
/// Returns `400`, `403`, `409` (on CAS mismatch, handled by caller), or `500`.
pub fn validate_and_commit_batch(
    loaded: &mut LoadedCatalog,
    entries: &[IncomingEntry],
    blobs: &[IncomingBlob],
    max_blob_bytes: usize,
) -> Result<(u64, [u8; 32]), ServerError> {
    if entries.is_empty() {
        return Err(ServerError::BadRequest {
            code: "empty_entries",
            message: "entries array must be non-empty".into(),
        });
    }
    if entries.len() > MAX_BATCH_ENTRIES {
        return Err(ServerError::BadRequest {
            code: "batch_too_large",
            message: "entries batch exceeds maximum limit of 500".into(),
        });
    }

    let provided_blobs = decode_and_verify_blobs(blobs, max_blob_bytes)?;
    let mut sim_state = loaded.state.clone();
    let mut decoded_rows = Vec::with_capacity(entries.len());
    let mut per_entry_ops: Vec<BatchEntryBlobs> = Vec::with_capacity(entries.len());
    let mut used_hashes = HashSet::new();

    for (idx, item) in entries.iter().enumerate() {
        let next_seq = loaded
            .state
            .head_seq()
            .checked_add(u64::try_from(idx).unwrap_or(u64::MAX) + 1)
            .ok_or_else(|| ServerError::BadRequest {
                code: "invalid_sequence",
                message: "entry sequence overflow".into(),
            })?;
        let row = decode_log_row(next_seq, item)?;
        let parsed = decode_entry(&row.entry).map_err(|e| ServerError::BadRequest {
            code: "invalid_cbor",
            message: e.to_string(),
        })?;
        if parsed.seq != next_seq || parsed.catalog_id != loaded.state.catalog_id {
            return Err(ServerError::BadRequest {
                code: "invalid_sequence",
                message: "entry seq or catalog_id does not match catalog head".into(),
            });
        }
        let plan = plan_entry_blobs(&sim_state, &parsed, &provided_blobs, &mut used_hashes)?;
        replay::apply(&mut sim_state, &row).map_err(|e| map_replay_error(&e))?;
        decoded_rows.push(row);
        per_entry_ops.push(plan);
    }

    if used_hashes.len() != provided_blobs.len() {
        return Err(ServerError::BadRequest {
            code: "orphan_blob",
            message: "request supplied unreferenced sealed blob(s)".into(),
        });
    }

    let mut store_items: Vec<(LogRow, Append<'_>)> = Vec::with_capacity(decoded_rows.len());
    for (row, plan) in decoded_rows.into_iter().zip(&per_entry_ops) {
        let mut extra = Append::default();
        for h in &plan.insert_hashes {
            let bytes = provided_blobs
                .get(h)
                .ok_or_else(|| ServerError::BadRequest {
                    code: "missing_blob",
                    message: "missing referenced sealed blob".into(),
                })?;
            extra.blobs.push((*h, bytes.as_slice()));
        }
        extra
            .delete_blobs
            .extend(plan.delete_hashes.iter().copied());
        store_items.push((row, extra));
    }

    let expect = Expect {
        head_seq: loaded.state.head_seq(),
        head_hash: loaded.state.head_hash(),
        rejected: Vec::new(),
    };
    loaded
        .catalog
        .append_batch(&store_items, &expect)
        .map_err(map_store_error)?;
    loaded.state = sim_state;
    Ok((loaded.state.head_seq(), loaded.state.head_hash()))
}

struct BatchEntryBlobs {
    insert_hashes: Vec<Hash>,
    delete_hashes: Vec<Hash>,
}

fn plan_entry_blobs(
    prior_state: &CatalogState,
    entry: &Entry,
    provided_blobs: &HashMap<Hash, Vec<u8>>,
    used_hashes: &mut HashSet<Hash>,
) -> Result<BatchEntryBlobs, ServerError> {
    let mut same_entry_puts: BTreeMap<(Uuid, Uuid, u64), Hash> = BTreeMap::new();
    let mut destroyed_in_entry: BTreeSet<(Uuid, Uuid, u64)> = BTreeSet::new();

    for op in &entry.ops {
        if let Op::VersionPut {
            set_id,
            secret_id,
            number,
            payload_hash,
            payload_len,
            ..
        } = op
        {
            if !valid_sealed_len(*payload_len) {
                return Err(ServerError::BadRequest {
                    code: "invalid_blob",
                    message: "payload_len is not valid ENVC padded length".into(),
                });
            }
            if let Some(blob) = provided_blobs.get(payload_hash)
                && u64::try_from(blob.len()).ok() != Some(*payload_len)
            {
                return Err(ServerError::BadRequest {
                    code: "invalid_blob",
                    message: "supplied blob length mismatches op payload_len".into(),
                });
            }
            same_entry_puts.insert((*set_id, *secret_id, *number), *payload_hash);
        } else if let Op::VersionState {
            set_id,
            secret_id,
            number,
            state: State::Destroyed,
            ..
        } = op
        {
            destroyed_in_entry.insert((*set_id, *secret_id, *number));
        }
    }

    let mut insert_hashes = Vec::new();
    for (key, hash) in &same_entry_puts {
        if destroyed_in_entry.contains(key) {
            continue;
        }
        if !provided_blobs.contains_key(hash) {
            return Err(ServerError::BadRequest {
                code: "missing_blob",
                message: "version.put requires matching sealed blob in request".into(),
            });
        }
        used_hashes.insert(*hash);
        insert_hashes.push(*hash);
    }

    let mut delete_hashes = Vec::new();
    for (set_id, secret_id, number) in &destroyed_in_entry {
        if same_entry_puts.contains_key(&(*set_id, *secret_id, *number)) {
            continue;
        }
        if let Some(secret) = prior_state.secrets.get(secret_id)
            && secret.set_id == *set_id
            && let Some(ver) = secret.version(*number)
            && ver.state != State::Destroyed
        {
            delete_hashes.push(ver.payload_hash);
        }
    }
    Ok(BatchEntryBlobs {
        insert_hashes,
        delete_hashes,
    })
}

fn decode_and_verify_blobs(
    blobs: &[IncomingBlob],
    max_blob_bytes: usize,
) -> Result<HashMap<Hash, Vec<u8>>, ServerError> {
    let mut map = HashMap::with_capacity(blobs.len());
    for item in blobs {
        let declared_hash: Hash = decode_lower_hex_fixed(&item.sha256)?;
        if map.contains_key(&declared_hash) {
            return Err(ServerError::BadRequest {
                code: "duplicate_blob",
                message: "duplicate blob sha256 in request".into(),
            });
        }
        let bytes = B64
            .decode(item.bytes_b64.as_bytes())
            .map_err(|_| ServerError::BadRequest {
                code: "invalid_blob",
                message: "invalid base64 blob encoding".into(),
            })?;
        if bytes.len() > max_blob_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(0);
        if bytes.len() < 306
            || !bytes.starts_with(b"ENVC\x02")
            || bytes.get(9) != Some(&24)
            || !valid_sealed_len(len_u64)
        {
            return Err(ServerError::BadRequest {
                code: "invalid_blob",
                message: "blob must carry valid padded ENVC v2 envelope header".into(),
            });
        }
        if sha256(&bytes) != declared_hash {
            return Err(ServerError::BadRequest {
                code: "blob_hash_mismatch",
                message: "blob bytes SHA-256 does not match declared sha256".into(),
            });
        }
        map.insert(declared_hash, bytes);
    }
    Ok(map)
}

fn decode_log_row(expected_seq: u64, incoming: &IncomingEntry) -> Result<LogRow, ServerError> {
    let entry = B64
        .decode(incoming.entry_b64.as_bytes())
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_cbor",
            message: "invalid base64 entry payload".into(),
        })?;
    let sig: [u8; 64] = decode_lower_hex_fixed(&incoming.signature)?;
    Ok(LogRow {
        seq: expected_seq,
        entry,
        sig,
    })
}

fn idempotent_or_conflict(
    existing: &CatalogState,
    catalog_id: &str,
    submitted_hash: Hash,
) -> Result<CreateOutcome, ServerError> {
    if existing.genesis_hash != submitted_hash {
        return Err(ServerError::Conflict {
            code: "already_exists",
            message: "catalog already exists with a different genesis entry".into(),
            receipt: None,
        });
    }
    Ok(CreateOutcome {
        created: false,
        catalog_id: catalog_id.to_owned(),
        genesis_hash: existing.genesis_hash,
        head_seq: existing.head_seq(),
        head_hash: existing.head_hash(),
    })
}

/// Checks if `signer_fp` currently holds an active role in `state`, optionally requiring write role.
///
/// # Errors
/// Returns `403 forbidden` or `403 role_required` if missing, removed, or read-only for writes.
pub fn check_member_role(
    state: &CatalogState,
    signer_fp: &str,
    require_writer: bool,
) -> Result<([u8; 32], Role), ServerError> {
    let Some(id_rec) = state.identities.get(signer_fp) else {
        return Err(ServerError::Forbidden {
            code: "forbidden",
            message: "signer is not enrolled in this catalog".into(),
        });
    };
    let Some(role) = id_rec.role else {
        return Err(ServerError::Forbidden {
            code: "forbidden",
            message: "signer identity has been removed".into(),
        });
    };
    if require_writer && !matches!(role, Role::Owner | Role::Writer) {
        return Err(ServerError::Forbidden {
            code: "role_required",
            message: "writer or owner role required".into(),
        });
    }
    Ok((id_rec.ed25519, role))
}

/// Returns `true` iff `blob_hash` is referenced by a non-destroyed version in `allowed_sets`.
#[must_use]
pub fn is_blob_in_set_scope(
    state: &CatalogState,
    blob_hash: &Hash,
    allowed_sets: &BTreeSet<Uuid>,
) -> bool {
    state.secrets.values().any(|sec| {
        allowed_sets.contains(&sec.set_id)
            && sec
                .versions
                .iter()
                .any(|ver| ver.state != State::Destroyed && ver.payload_hash == *blob_hash)
    })
}

/// Snapshot of both `control.sqlite` and an optional catalog database taken atomically.
#[derive(Debug, Clone)]
pub struct StatePairSnapshot {
    pub catalog: Option<CatalogSnapshot>,
    pub control_bytes: Vec<u8>,
}

/// Captures an atomic snapshot of `(catalog_id, control.sqlite)` respecting canonical lock order
/// (`CatalogPool` -> `CatalogHandle` -> `ControlDb`).
///
/// # Errors
/// Returns `ServerError` on invalid UUID, SQLite failure, size overflow, or I/O error.
pub fn snapshot_state_pair(
    pool: &CatalogPool,
    control_db: &ControlDb,
    catalog_id: &str,
) -> Result<StatePairSnapshot, ServerError> {
    let (uuid, db_path) = pool.resolve_path(catalog_id)?;
    let (handle_opt, inserted_empty) = {
        let mut pool_guard = pool.lock_pool()?;
        if let Some(existing) = pool_guard.get(catalog_id) {
            (Some(Arc::clone(existing)), false)
        } else if db_path.exists() {
            let slot = Arc::new(CatalogHandle::empty());
            pool_guard.insert(catalog_id.to_owned(), Arc::clone(&slot));
            (Some(slot), true)
        } else {
            // Keep CatalogPool lock across ControlDb snapshot to prevent torn reads vs create_catalog.
            let ctrl_guard = control_db.lock_conn()?;
            let control_bytes = snapshot_control_with_guard(&control_db.path, &ctrl_guard)?;
            return Ok(StatePairSnapshot {
                catalog: None,
                control_bytes,
            });
        }
    };
    if let Some(handle) = handle_opt {
        let res = (|| {
            let mut slot_guard = handle.lock_raw()?;
            if slot_guard.is_none() && db_path.exists() {
                let loaded = open_verified_catalog(&db_path, &uuid).map_err(map_store_error)?;
                *slot_guard = Some(loaded);
            }
            let ctrl_guard = control_db.lock_conn()?;
            let control_bytes = snapshot_control_with_guard(&control_db.path, &ctrl_guard)?;
            let cat = if let Some(loaded) = slot_guard.as_ref() {
                Some(CatalogSnapshot {
                    head_seq: loaded.state.head_seq(),
                    head_hash: loaded.state.head_hash(),
                    bytes: read_bounded_file(&db_path)?,
                })
            } else {
                None
            };
            Ok(StatePairSnapshot {
                catalog: cat,
                control_bytes,
            })
        })();
        if inserted_empty
            && !matches!(
                res,
                Ok(StatePairSnapshot {
                    catalog: Some(_),
                    ..
                })
            )
        {
            evict_empty_handle(pool, catalog_id, &handle);
        }
        return res;
    }
    unreachable!("handle_opt handled cleanly across all branches")
}

/// Validates both control and optional catalog snapshots in temporary files before atomically
/// swapping them in canonical lock order (`CatalogPool -> CatalogHandle -> NonceStore -> ControlDb`)
/// with rollback backups and clamped durable nonce reload.
///
/// # Errors
/// Returns `400 invalid_state`, `503 nonce_cache_saturated`, or `500` on I/O errors without
/// leaving partial state behind.
pub fn hydrate_state_pair(
    pool: &CatalogPool,
    control_db: &ControlDb,
    nonce_store: &NonceStore,
    catalog_id: &str,
    control_bytes: &[u8],
    catalog_bytes: Option<&[u8]>,
    now_ms: i64,
) -> Result<Option<(u64, [u8; 32])>, ServerError> {
    let (uuid, db_path) = pool.resolve_path(catalog_id)?;
    let (temp_ctrl, active_nonces) = prepare_control_temp(
        &control_db.path,
        control_bytes,
        now_ms,
        nonce_store.ttl_ms(),
        nonce_store.capacity(),
    )?;
    let temp_cat = match catalog_bytes {
        Some(bytes) => {
            ensure_private_dir(&pool.catalogs_dir)?;
            Some(prepare_catalog_temp(&db_path, &uuid, bytes)?)
        }
        None => None,
    };

    let slot_opt = match temp_cat.as_ref() {
        Some(_) => {
            let mut pg = pool.lock_pool()?;
            Some(Arc::clone(
                pg.entry(catalog_id.to_owned())
                    .or_insert_with(|| Arc::new(CatalogHandle::empty())),
            ))
        }
        None => None,
    };
    let res = (|| {
        let mut slot_guard = match slot_opt.as_ref() {
            Some(h) => Some(h.lock_raw()?),
            None => None,
        };
        nonce_store.with_hydrate_commit(&active_nonces, now_ms, || {
            let mut ctrl_guard = control_db.lock_conn()?;
            commit_hydrated_pair(
                &control_db.path,
                &mut ctrl_guard,
                temp_ctrl,
                &db_path,
                &uuid,
                slot_guard.as_deref_mut(),
                temp_cat,
            )
        })
    })();
    if res.is_err()
        && let Some(ref handle) = slot_opt
    {
        evict_empty_handle(pool, catalog_id, handle);
    }
    res
}

fn evict_empty_handle(pool: &CatalogPool, catalog_id: &str, handle: &Arc<CatalogHandle>) {
    if let Ok(mut pg) = pool.lock_pool() {
        let should_remove = pg.get(catalog_id).is_some_and(|cur| {
            Arc::ptr_eq(cur, handle) && cur.lock_raw().is_ok_and(|g| g.is_none())
        });
        if should_remove {
            pg.remove(catalog_id);
        }
    }
}

fn commit_hydrated_pair(
    ctrl_path: &Path,
    ctrl_guard: &mut Connection,
    mut temp_ctrl: TempCleanup,
    cat_path: &Path,
    uuid: &Uuid,
    slot_opt: Option<&mut Option<LoadedCatalog>>,
    cat_prep: Option<(TempCleanup, u64, [u8; 32])>,
) -> Result<Option<(u64, [u8; 32])>, ServerError> {
    let ctrl_bak = swap_control_with_backup(ctrl_path, ctrl_guard, &mut temp_ctrl)?;
    let cat_res = if let (Some(slot), Some((mut temp_cat, seq, hash))) = (slot_opt, cat_prep) {
        swap_catalog_with_backup(cat_path, uuid, slot, &mut temp_cat)
            .map(|bak| (bak, Some((seq, hash))))
    } else {
        Ok((None, None))
    };
    let (cat_bak, cat_head) = match cat_res {
        Ok(v) => v,
        Err(e) => {
            rollback_control(ctrl_path, ctrl_guard, ctrl_bak.as_deref());
            return Err(e);
        }
    };
    if let Some(bak) = ctrl_bak {
        cleanup_sqlite_pair(&bak);
    }
    if let Some(bak) = cat_bak {
        cleanup_sqlite_pair(&bak);
    }
    Ok(cat_head)
}

fn swap_control_with_backup(
    ctrl_path: &Path,
    ctrl_guard: &mut Connection,
    temp_ctrl: &mut TempCleanup,
) -> Result<Option<PathBuf>, ServerError> {
    let ctrl_bak = if ctrl_path.exists() {
        Some(unique_temp_path(ctrl_path, "bak")?)
    } else {
        None
    };
    let placeholder = Connection::open_in_memory()
        .map_err(|e| ServerError::Internal(format!("placeholder sqlite: {e}")))?;
    let (busy, _, _): (i64, i64, i64) = ctrl_guard
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| ServerError::Internal(format!("checkpoint control.sqlite: {e}")))?;
    if busy != 0 {
        return Err(ServerError::Internal(
            "control.sqlite checkpoint busy before swap".into(),
        ));
    }
    let jm: String = ctrl_guard
        .query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))
        .map_err(|e| ServerError::Internal(format!("control.sqlite delete journal: {e}")))?;
    if !jm.eq_ignore_ascii_case("delete") {
        return Err(ServerError::Internal(
            "control.sqlite failed to switch to DELETE journal mode".into(),
        ));
    }
    drop(std::mem::replace(ctrl_guard, placeholder));

    let swap_res = (|| {
        if let Some(ref bak) = ctrl_bak {
            fs::rename(ctrl_path, bak)
                .map_err(|e| ServerError::Internal(format!("backup control.sqlite: {e}")))?;
        }
        fs::rename(&temp_ctrl.path, ctrl_path)
            .map_err(|e| ServerError::Internal(format!("replace control.sqlite: {e}")))?;
        temp_ctrl.armed = false;
        cleanup_sqlite_sidecars(ctrl_path);
        restrict_file_mode(ctrl_path)?;
        sync_parent_dir(ctrl_path);
        *ctrl_guard = open_hardened_control(ctrl_path)?;
        Ok(())
    })();
    if let Err(e) = swap_res {
        rollback_control(ctrl_path, ctrl_guard, ctrl_bak.as_deref());
        return Err(e);
    }
    Ok(ctrl_bak)
}

fn rollback_control(ctrl_path: &Path, ctrl_guard: &mut Connection, ctrl_bak: Option<&Path>) {
    let placeholder = Connection::open_in_memory();
    if let Ok(ph) = placeholder {
        drop(std::mem::replace(ctrl_guard, ph));
    }
    match ctrl_bak {
        Some(bak) if bak.exists() => {
            cleanup_sqlite_sidecars(ctrl_path);
            let _ = fs::rename(bak, ctrl_path);
            let _ = restrict_file_mode(ctrl_path);
            sync_parent_dir(ctrl_path);
        }
        Some(_) => {}
        None => {
            cleanup_sqlite_pair(ctrl_path);
            sync_parent_dir(ctrl_path);
        }
    }
    if ctrl_path.exists()
        && let Ok(reopened) = open_hardened_control(ctrl_path)
    {
        *ctrl_guard = reopened;
    }
}

fn swap_catalog_with_backup(
    db_path: &Path,
    uuid: &Uuid,
    slot: &mut Option<LoadedCatalog>,
    temp_cat: &mut TempCleanup,
) -> Result<Option<PathBuf>, ServerError> {
    let cat_bak = if db_path.exists() {
        Some(unique_temp_path(db_path, "bak")?)
    } else {
        None
    };
    drop(slot.take());

    let swap_res = (|| {
        if let Some(ref bak) = cat_bak {
            fs::rename(db_path, bak)
                .map_err(|e| ServerError::Internal(format!("backup catalog sqlite: {e}")))?;
        }
        fs::rename(&temp_cat.path, db_path)
            .map_err(|e| ServerError::Internal(format!("replace catalog sqlite: {e}")))?;
        temp_cat.armed = false;
        cleanup_sqlite_sidecars(db_path);
        restrict_file_mode(db_path)?;
        sync_parent_dir(db_path);
        let loaded = open_verified_catalog(db_path, uuid).map_err(map_store_error)?;
        *slot = Some(loaded);
        Ok(())
    })();
    if let Err(e) = swap_res {
        rollback_catalog(db_path, uuid, slot, cat_bak.as_deref());
        return Err(e);
    }
    Ok(cat_bak)
}

fn rollback_catalog(
    db_path: &Path,
    uuid: &Uuid,
    slot: &mut Option<LoadedCatalog>,
    bak: Option<&Path>,
) {
    drop(slot.take());
    if let Some(backup_path) = bak {
        if backup_path.exists() {
            cleanup_sqlite_sidecars(db_path);
            let _ = fs::rename(backup_path, db_path);
            let _ = restrict_file_mode(db_path);
            sync_parent_dir(db_path);
        }
        if db_path.exists()
            && let Ok(loaded) = open_verified_catalog(db_path, uuid)
        {
            *slot = Some(loaded);
        }
    } else {
        cleanup_sqlite_pair(db_path);
        sync_parent_dir(db_path);
    }
}

fn open_verified_catalog(db_path: &Path, uuid: &Uuid) -> Result<LoadedCatalog, StoreError> {
    let catalog = Catalog::open(db_path)?;
    if !catalog.is_writable() || catalog.catalog_id() != uuid {
        return Err(StoreError::File(
            "catalog identity or writability check failed",
        ));
    }
    catalog.set_busy_timeout(Duration::from_secs(5))?;
    let rows = catalog.rows()?;
    let state = replay(uuid, &rows).map_err(StoreError::Replay)?;
    Ok(LoadedCatalog { catalog, state })
}

struct TempCleanup {
    path: PathBuf,
    armed: bool,
}

impl TempCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
}

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if self.armed {
            cleanup_sqlite_pair(&self.path);
        }
    }
}

fn snapshot_control_with_guard(path: &Path, guard: &Connection) -> Result<Vec<u8>, ServerError> {
    let snap_dir = path
        .parent()
        .ok_or_else(|| ServerError::Internal("control path has no parent".into()))?
        .join(".snap");
    ensure_private_dir(&snap_dir)?;
    let rand_bytes = envs_crypto::random::bytes::<8>()
        .map_err(|e| ServerError::Internal(format!("temp suffix rng: {e}")))?;
    let temp_path = snap_dir.join(format!("control.{}.snap.tmp", hex_lower(&rand_bytes)));
    let _cleanup = TempCleanup::new(temp_path.clone());
    let temp_str = temp_path
        .to_str()
        .ok_or_else(|| ServerError::Internal("non-UTF-8 temp snapshot path".into()))?;
    guard
        .execute("VACUUM INTO ?1", params![temp_str])
        .map_err(|e| ServerError::Internal(format!("vacuum control snapshot: {e}")))?;
    restrict_file_mode(&temp_path)?;
    read_bounded_file(&temp_path)
}

fn read_bounded_file(path: &Path) -> Result<Vec<u8>, ServerError> {
    let file = File::open(path)
        .map_err(|e| ServerError::Internal(format!("open snapshot {}: {e}", path.display())))?;
    let cap = u64::try_from(MAX_STATE_SNAPSHOT_BYTES).unwrap_or(u64::MAX);
    let mut out = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| ServerError::Internal(format!("read snapshot {}: {e}", path.display())))?;
    if out.len() > MAX_STATE_SNAPSHOT_BYTES {
        return Err(ServerError::Internal(
            "snapshot file exceeds 64 MiB limit".into(),
        ));
    }
    Ok(out)
}

type NonceRow = (String, String, i64);

fn prepare_control_temp(
    ctrl_path: &Path,
    bytes: &[u8],
    now_ms: i64,
    ttl_ms: i64,
    capacity: usize,
) -> Result<(TempCleanup, Vec<NonceRow>), ServerError> {
    if bytes.is_empty() || bytes.len() > MAX_STATE_SNAPSHOT_BYTES {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot is empty or exceeds size limit".into(),
        });
    }
    if bytes.len() >= 20 && (bytes[18] == 2 || bytes[19] == 2) {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot must not carry WAL journal mode bytes".into(),
        });
    }
    let temp_path = unique_temp_path(ctrl_path, "restore")?;
    let guard = TempCleanup::new(temp_path.clone());
    write_private_temp(&temp_path, bytes)?;
    let nonces = validate_control_temp(&temp_path, now_ms, ttl_ms, capacity)?;
    Ok((guard, nonces))
}

fn prepare_catalog_temp(
    db_path: &Path,
    uuid: &Uuid,
    bytes: &[u8],
) -> Result<(TempCleanup, u64, [u8; 32]), ServerError> {
    if bytes.is_empty() || bytes.len() > MAX_STATE_SNAPSHOT_BYTES {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "catalog snapshot is empty or exceeds size limit".into(),
        });
    }
    if bytes.len() >= 20 && (bytes[18] == 2 || bytes[19] == 2) {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "catalog snapshot must not carry WAL journal mode bytes".into(),
        });
    }
    let temp_path = unique_temp_path(db_path, "hydrate")?;
    let guard = TempCleanup::new(temp_path.clone());
    write_private_temp(&temp_path, bytes)?;
    verify_catalog_sqlite_integrity(&temp_path)?;
    let probe = Catalog::open(&temp_path).map_err(map_hydrate_store_error)?;
    if !probe.is_writable() || probe.catalog_id() != uuid {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "catalog snapshot catalog_id or writability mismatch".into(),
        });
    }
    let rows = probe.rows().map_err(map_hydrate_store_error)?;
    let state = replay(uuid, &rows).map_err(|e| map_replay_error(&e))?;
    Ok((guard, state.head_seq(), state.head_hash()))
}

fn verify_catalog_sqlite_integrity(path: &Path) -> Result<(), ServerError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ServerError::BadRequest {
        code: "invalid_state",
        message: "malformed catalog SQLite snapshot".into(),
    })?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .and_then(|_| conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false))
        .map_err(|e| ServerError::Internal(format!("catalog integrity config: {e}")))?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH)
        .map_err(|e| ServerError::Internal(format!("catalog integrity limit: {e}")))?;
    conn.execute_batch("PRAGMA mmap_size = 0; PRAGMA cell_size_check = ON;")
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "catalog snapshot pragma failed".into(),
        })?;
    let ic: String = conn
        .query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "catalog snapshot failed SQLite integrity_check".into(),
        })?;
    if ic != "ok" {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "catalog snapshot integrity check returned errors".into(),
        });
    }
    Ok(())
}

fn unique_temp_path(target: &Path, tag: &str) -> Result<PathBuf, ServerError> {
    let rand_bytes = envs_crypto::random::bytes::<8>()
        .map_err(|e| ServerError::Internal(format!("temp suffix rng: {e}")))?;
    let suffix = hex_lower(&rand_bytes);
    let mut name = OsString::from(".");
    name.push(
        target
            .file_name()
            .ok_or_else(|| ServerError::Internal("invalid sqlite filename".into()))?,
    );
    name.push(format!(".{tag}.{suffix}.tmp"));
    let parent = target
        .parent()
        .ok_or_else(|| ServerError::Internal("sqlite path has no parent".into()))?;
    Ok(parent.join(name))
}

fn write_private_temp(path: &Path, bytes: &[u8]) -> Result<(), ServerError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| ServerError::Internal(format!("create temp snapshot: {e}")))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| ServerError::Internal(format!("write temp snapshot: {e}")))
}

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn cleanup_sqlite_sidecars(path: &Path) {
    let _ = fs::remove_file(sidecar_path(path, "-wal"));
    let _ = fs::remove_file(sidecar_path(path, "-shm"));
    let _ = fs::remove_file(sidecar_path(path, "-journal"));
}

fn cleanup_sqlite_pair(path: &Path) {
    let _ = fs::remove_file(path);
    cleanup_sqlite_sidecars(path);
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn open_hardened_control(path: &Path) -> Result<Connection, ServerError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| ServerError::Internal(format!("reopen control.sqlite: {e}")))?;
    harden_control_conn(&conn)?;
    migrate_control_schema(&conn)?;
    Ok(conn)
}

fn validate_control_temp(
    path: &Path,
    now_ms: i64,
    ttl_ms: i64,
    capacity: usize,
) -> Result<Vec<NonceRow>, ServerError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ServerError::BadRequest {
        code: "invalid_state",
        message: "malformed control SQLite snapshot".into(),
    })?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .and_then(|_| conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false))
        .map_err(|e| ServerError::Internal(format!("control snapshot config: {e}")))?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH)
        .map_err(|e| ServerError::Internal(format!("control snapshot limit: {e}")))?;
    conn.execute_batch("PRAGMA mmap_size = 0; PRAGMA cell_size_check = ON;")
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot pragma failed".into(),
        })?;
    let ic: String = conn
        .query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot failed SQLite integrity_check".into(),
        })?;
    if ic != "ok" {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot integrity check returned errors".into(),
        });
    }
    check_control_schema_objects(&conn)?;
    migrate_control_schema(&conn).map_err(|_| ServerError::BadRequest {
        code: "invalid_state",
        message: "control snapshot failed schema verification".into(),
    })?;
    let max_exp = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| ServerError::Internal("nonce expiry timestamp overflow".into()))?;
    conn.execute(
        "DELETE FROM nonces WHERE expires_at_ms <= ?1",
        params![now_ms],
    )
    .and_then(|_| {
        conn.execute(
            "UPDATE nonces SET expires_at_ms = ?1 WHERE expires_at_ms > ?1",
            params![max_exp],
        )
    })
    .map_err(|_| ServerError::BadRequest {
        code: "invalid_state",
        message: "control snapshot nonces clamp failed".into(),
    })?;
    let jm: String = conn
        .query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "cannot finalize control snapshot".into(),
        })?;
    if !jm.eq_ignore_ascii_case("delete") {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot could not enter DELETE journal mode".into(),
        });
    }
    read_nonces_from_conn(&conn, now_ms, capacity)
}

fn normalize_schema_sql(raw: Option<String>) -> String {
    raw.unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("IF NOT EXISTS ", "")
}

fn collect_schema_map(
    conn: &Connection,
) -> Result<BTreeMap<(String, String, String), String>, ServerError> {
    let mut stmt = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "cannot inspect control snapshot schema".into(),
        })?;
    let mut rows = stmt.query([]).map_err(|_| ServerError::BadRequest {
        code: "invalid_state",
        message: "cannot query control snapshot schema".into(),
    })?;
    let mut map = BTreeMap::new();
    while let Some(r) = rows.next().map_err(|_| ServerError::BadRequest {
        code: "invalid_state",
        message: "corrupt control snapshot sqlite_master row".into(),
    })? {
        let kind: String = r.get(0).map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "corrupt control snapshot schema kind".into(),
        })?;
        let name: String = r.get(1).map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "corrupt control snapshot schema name".into(),
        })?;
        let tbl_name: String = r.get(2).map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "corrupt control snapshot schema tbl_name".into(),
        })?;
        let sql: Option<String> = r.get(3).map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "corrupt control snapshot schema sql".into(),
        })?;
        if kind == "table" && name == "sqlite_sequence" {
            continue;
        }
        map.insert((kind, name, tbl_name), normalize_schema_sql(sql));
    }
    Ok(map)
}

fn check_control_schema_objects(conn: &Connection) -> Result<(), ServerError> {
    let canon = Connection::open_in_memory()
        .map_err(|e| ServerError::Internal(format!("canonical schema init: {e}")))?;
    canon
        .execute_batch(CONTROL_SCHEMA_SQL)
        .map_err(|e| ServerError::Internal(format!("canonical schema batch: {e}")))?;
    let expected = collect_schema_map(&canon)?;
    let actual = collect_schema_map(conn)?;
    if actual != expected {
        return Err(ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot schema does not match canonical control schema".into(),
        });
    }
    Ok(())
}

fn read_nonces_from_conn(
    conn: &Connection,
    now_ms: i64,
    capacity: usize,
) -> Result<Vec<NonceRow>, ServerError> {
    let limit = i64::try_from(capacity.saturating_add(1)).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT signer_fp, nonce, expires_at_ms FROM nonces WHERE expires_at_ms > ?1 LIMIT ?2",
        )
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot nonces table invalid".into(),
        })?;
    let mut rows = stmt
        .query(params![now_ms, limit])
        .map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "control snapshot nonces query failed".into(),
        })?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(|_| ServerError::BadRequest {
        code: "invalid_state",
        message: "corrupt nonce row in control snapshot".into(),
    })? {
        let fp: String = r.get(0).map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "invalid nonce signer_fp".into(),
        })?;
        let nonce: String = r.get(1).map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "invalid nonce value".into(),
        })?;
        let exp: i64 = r.get(2).map_err(|_| ServerError::BadRequest {
            code: "invalid_state",
            message: "invalid nonce expires_at_ms".into(),
        })?;
        out.push((fp, nonce, exp));
    }
    if out.len() > capacity {
        return Err(ServerError::ServiceUnavailable {
            code: "nonce_cache_saturated",
            message: "durable nonce count exceeds cache capacity".into(),
            retry_after_secs: Some(60),
        });
    }
    Ok(out)
}

fn migrate_control_schema(conn: &Connection) -> Result<(), ServerError> {
    let has_provider: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('oidc_bindings') WHERE name = 'provider'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| ServerError::Internal(format!("inspect oidc_bindings schema: {e}")))?;
    if has_provider == 0 {
        conn.execute_batch(
            "ALTER TABLE oidc_bindings ADD COLUMN provider TEXT NOT NULL DEFAULT 'generic';",
        )
        .map_err(|e| ServerError::Internal(format!("migrate oidc_bindings.provider: {e}")))?;
    }
    Ok(())
}

fn harden_control_conn(conn: &Connection) -> Result<(), ServerError> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|e| ServerError::Internal(format!("defensive config: {e}")))?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(|e| ServerError::Internal(format!("trusted_schema config: {e}")))?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH)
        .map_err(|e| ServerError::Internal(format!("sqlite limit length: {e}")))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| ServerError::Internal(format!("control pragmas: {e}")))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| ServerError::Internal(format!("busy_timeout: {e}")))?;
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), ServerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|e| {
                ServerError::Internal(format!("create directory {}: {e}", dir.display()))
            })?;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| ServerError::Internal(format!("chmod 0700 {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| {
            ServerError::Internal(format!("create directory {}: {e}", dir.display()))
        })?;
    }
    Ok(())
}

fn restrict_file_mode(path: &Path) -> Result<(), ServerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                ServerError::Internal(format!("chmod 0600 {}: {e}", path.display()))
            })?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn map_replay_error(err: &ReplayError) -> ServerError {
    if err.reason.contains("owner")
        || err.reason.contains("writer")
        || err.reason.contains("removed")
        || err.reason.contains("role")
        || err.reason.contains("holds")
    {
        ServerError::Forbidden {
            code: "role_required",
            message: format!("replay seq {}: {}", err.seq, err.reason),
        }
    } else if err.reason.contains("signature") {
        ServerError::Unauthorized {
            code: "invalid_signature",
            message: format!("replay seq {}: {}", err.seq, err.reason),
        }
    } else {
        ServerError::BadRequest {
            code: "invalid_cbor",
            message: format!("replay seq {}: {}", err.seq, err.reason),
        }
    }
}

fn map_hydrate_store_error(err: StoreError) -> ServerError {
    match err {
        StoreError::File(msg) => ServerError::BadRequest {
            code: "invalid_state",
            message: format!("invalid catalog snapshot: {msg}"),
        },
        StoreError::Input(msg) => ServerError::BadRequest {
            code: "invalid_state",
            message: msg.into(),
        },
        StoreError::Sqlite(_) => ServerError::BadRequest {
            code: "invalid_state",
            message: "malformed catalog SQLite snapshot".into(),
        },
        other => ServerError::Internal(format!("catalog hydrate error: {other}")),
    }
}

fn map_store_error(err: StoreError) -> ServerError {
    match err {
        StoreError::Conflict => ServerError::Conflict {
            code: "head_conflict",
            message: "catalog head moved concurrently".into(),
            receipt: None,
        },
        StoreError::Input(msg) => ServerError::BadRequest {
            code: "invalid_request",
            message: msg.into(),
        },
        other => ServerError::Internal(format!("store error: {other}")),
    }
}
