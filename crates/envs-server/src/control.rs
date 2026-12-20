//! Control-plane persistence for schedules, OIDC bindings, write-only webhooks, and audit logs.

use std::collections::BTreeSet;

use rusqlite::{Connection, params};
use serde::Serialize;
use zeroize::Zeroizing;

use envs_crypto::Key32;
use envs_crypto::ctx::ctx;
use envs_crypto::envelope::{open, seal};
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::kdf::hkdf32_salted;
use envs_crypto::random;

use crate::error::{ServerError, format_utc_rfc3339_ms, now_utc_ms};
use crate::oidc::{OidcBindingRec, OidcProvider, ValidatedOidcBinding};
use crate::protocol::parse_uuidv7_strict;
use crate::storage::ControlDb;

const MAX_AUDIT_ROWS_PER_CATALOG: i64 = 10_000;
const MAX_SCHEDULE_INTERVAL_DAYS: u32 = 3650;
const VALID_WEBHOOK_EVENTS: [&str; 4] = [
    "entry.appended",
    "rotation.due",
    "rotation.overdue",
    "entitlement.paused",
];

/// Per-set secret rotation schedule stored in `control.sqlite`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScheduleRec {
    pub set_id: String,
    pub interval_days: u32,
    pub warn_days: u32,
    pub updated_at: String,
}

/// Public webhook metadata returned by `GET /v2/catalogs/{id}/webhooks` (no secret material).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WebhookPublicRec {
    pub webhook_id: String,
    pub catalog_id: String,
    pub url: String,
    pub events: Vec<String>,
    pub created_by: String,
    pub created_at: String,
}

/// One-time webhook creation response containing plaintext HMAC secret once.
#[derive(Debug, Clone, Serialize)]
pub struct WebhookCreatedResp {
    pub webhook_id: String,
    pub catalog_id: String,
    pub url: String,
    pub events: Vec<String>,
    pub secret: String,
    pub created_by: String,
    pub created_at: String,
}

/// Internal webhook target carrying ciphertext secret for the async delivery worker.
#[derive(Debug, Clone)]
pub struct WebhookDeliveryTarget {
    pub webhook_id: String,
    pub catalog_id: String,
    pub url: String,
    pub secret_enc: Vec<u8>,
}

/// Paginated audit log entry returned by `GET /v2/catalogs/{id}/audit`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditEntryRec {
    pub seq_id: i64,
    pub catalog_id: String,
    pub timestamp: String,
    pub actor_kind: String,
    pub actor_id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub status_code: u16,
}

/// Generates a fresh canonical lowercase `UUIDv7` string.
///
/// # Errors
/// Returns `ServerError::Internal` if CSPRNG or system clock fails.
pub fn new_uuid_v7_string() -> Result<String, ServerError> {
    let mut raw: [u8; 16] =
        random::bytes().map_err(|e| ServerError::Internal(format!("uuid_v7 csprng: {e}")))?;
    let now_ms = u64::try_from(now_utc_ms()?).unwrap_or(0);
    let ms_bytes = now_ms.to_be_bytes();
    raw[..6].copy_from_slice(&ms_bytes[2..]);
    raw[6] = 0x70 | (raw[6] & 0x0f);
    raw[8] = 0x80 | (raw[8] & 0x3f);
    let h = hex_lower(&raw);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Derives the symmetric envelope key used to encrypt webhook HMAC secrets in `control.sqlite`.
#[must_use]
pub fn derive_webhook_seal_key(hub_seed: &Key32) -> Key32 {
    hkdf32_salted(
        Some(b"control.sqlite"),
        hub_seed.expose(),
        b"envs-hub-v2-webhook-secret-key",
    )
}

/// Decrypts an encrypted webhook HMAC secret for async signing (`webhooks` worker only).
///
/// # Errors
/// Returns `ServerError::Internal` if envelope decryption or secret length validation fails.
pub fn unseal_webhook_secret(
    hub_seed: &Key32,
    catalog_id: &str,
    webhook_id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ServerError> {
    let key = derive_webhook_seal_key(hub_seed);
    let context = ctx(
        "hub-v2-webhook-secret",
        &[catalog_id.as_bytes(), webhook_id.as_bytes()],
    );
    let (_epoch, plain) = open(&key, sealed, &context)
        .map_err(|_| ServerError::Internal("failed to unseal stored webhook secret".into()))?;
    let arr: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| ServerError::Internal("corrupt webhook secret length".into()))?;
    Ok(Zeroizing::new(arr))
}

/// Inserts or updates a rotation reminder schedule for `(catalog_id, set_id)`.
///
/// # Errors
/// Returns `400 invalid_request` if bounds fail or `ServerError::Internal` on SQLite errors.
pub fn upsert_schedule(
    db: &ControlDb,
    catalog_id: &str,
    set_id: &str,
    interval_days: u32,
    warn_days: u32,
    now_ms: i64,
) -> Result<ScheduleRec, ServerError> {
    let _ = parse_uuidv7_strict(catalog_id)?;
    let _ = parse_uuidv7_strict(set_id)?;
    if interval_days == 0
        || interval_days > MAX_SCHEDULE_INTERVAL_DAYS
        || warn_days >= interval_days
    {
        return Err(ServerError::BadRequest {
            code: "invalid_request",
            message: "schedule requires 1 <= interval_days <= 3650 and warn_days < interval_days"
                .into(),
        });
    }
    let updated_at = format_utc_rfc3339_ms(now_ms)?;
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO schedules (catalog_id, set_id, interval_days, warn_days, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(catalog_id, set_id) DO UPDATE SET
               interval_days = excluded.interval_days,
               warn_days = excluded.warn_days,
               updated_at = excluded.updated_at",
            params![
                catalog_id,
                set_id,
                i64::from(interval_days),
                i64::from(warn_days),
                updated_at
            ],
        )
        .map_err(|e| ServerError::Internal(format!("upsert schedule: {e}")))?;
        Ok(())
    })?;
    Ok(ScheduleRec {
        set_id: set_id.to_owned(),
        interval_days,
        warn_days,
        updated_at,
    })
}

/// Lists all rotation reminder schedules configured on `catalog_id`.
///
/// # Errors
/// Returns `ServerError::Internal` if querying SQLite fails.
pub fn list_schedules(db: &ControlDb, catalog_id: &str) -> Result<Vec<ScheduleRec>, ServerError> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT set_id, interval_days, warn_days, updated_at
                 FROM schedules WHERE catalog_id = ?1 ORDER BY set_id ASC",
            )
            .map_err(|e| ServerError::Internal(format!("prepare list_schedules: {e}")))?;
        let mut rows = stmt
            .query(params![catalog_id])
            .map_err(|e| ServerError::Internal(format!("query list_schedules: {e}")))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| ServerError::Internal(format!("read schedule row: {e}")))?
        {
            let interval_i64: i64 = r
                .get(1)
                .map_err(|e| ServerError::Internal(format!("read interval_days: {e}")))?;
            let warn_i64: i64 = r
                .get(2)
                .map_err(|e| ServerError::Internal(format!("read warn_days: {e}")))?;
            out.push(ScheduleRec {
                set_id: r
                    .get(0)
                    .map_err(|e| ServerError::Internal(format!("read schedule set_id: {e}")))?,
                interval_days: u32::try_from(interval_i64).unwrap_or(u32::MAX),
                warn_days: u32::try_from(warn_i64).unwrap_or(0),
                updated_at: r
                    .get(3)
                    .map_err(|e| ServerError::Internal(format!("read updated_at: {e}")))?,
            });
        }
        Ok(out)
    })
}

/// Persists a validated OIDC workload binding (`POST /v2/catalogs/{id}/oidc-bindings`).
///
/// # Errors
/// Returns `ServerError::Internal` if serialization or SQLite insert fails.
pub fn insert_oidc_binding(
    db: &ControlDb,
    catalog_id: &str,
    valid: &ValidatedOidcBinding,
    created_by: &str,
    now_ms: i64,
) -> Result<OidcBindingRec, ServerError> {
    let binding_id = new_uuid_v7_string()?;
    let created_at = format_utc_rfc3339_ms(now_ms)?;
    let claims_json = serde_json::to_string(&valid.claims)
        .map_err(|e| ServerError::Internal(format!("serialize claims: {e}")))?;
    let scope_json = serde_json::to_string(&valid.set_scope)
        .map_err(|e| ServerError::Internal(format!("serialize set_scope: {e}")))?;
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO oidc_bindings
             (binding_id, catalog_id, provider, issuer, subject, claims_json, set_scope_json, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                binding_id,
                catalog_id,
                valid.provider.as_str(),
                valid.issuer,
                valid.subject,
                claims_json,
                scope_json,
                created_by,
                created_at
            ],
        )
        .map_err(|e| ServerError::Internal(format!("insert oidc binding: {e}")))?;
        Ok(())
    })?;
    Ok(OidcBindingRec {
        binding_id,
        catalog_id: catalog_id.to_owned(),
        provider: valid.provider,
        issuer: valid.issuer.clone(),
        subject: valid.subject.clone(),
        claims: valid.claims.clone(),
        set_scope: valid.set_scope.clone(),
        created_by: created_by.to_owned(),
        created_at,
    })
}

/// Lists all OIDC workload bindings attached to `catalog_id`.
///
/// # Errors
/// Returns `ServerError::Internal` if SQLite query or row decoding fails.
pub fn list_oidc_bindings(
    db: &ControlDb,
    catalog_id: &str,
) -> Result<Vec<OidcBindingRec>, ServerError> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT binding_id, catalog_id, provider, issuer, subject, claims_json, set_scope_json, created_by, created_at
                 FROM oidc_bindings WHERE catalog_id = ?1 ORDER BY created_at ASC, binding_id ASC",
            )
            .map_err(|e| ServerError::Internal(format!("prepare list_oidc_bindings: {e}")))?;
        let mut rows = stmt
            .query(params![catalog_id])
            .map_err(|e| ServerError::Internal(format!("query oidc_bindings: {e}")))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| ServerError::Internal(format!("read oidc binding: {e}")))?
        {
            out.push(decode_oidc_row(r)?);
        }
        Ok(out)
    })
}

fn decode_oidc_row(r: &rusqlite::Row<'_>) -> Result<OidcBindingRec, ServerError> {
    let provider_raw: String = r
        .get(2)
        .map_err(|e| ServerError::Internal(format!("read provider: {e}")))?;
    let claims_raw: String = r
        .get(5)
        .map_err(|e| ServerError::Internal(format!("read claims_json: {e}")))?;
    let scope_raw: String = r
        .get(6)
        .map_err(|e| ServerError::Internal(format!("read set_scope_json: {e}")))?;
    Ok(OidcBindingRec {
        binding_id: r
            .get(0)
            .map_err(|e| ServerError::Internal(format!("read binding_id: {e}")))?,
        catalog_id: r
            .get(1)
            .map_err(|e| ServerError::Internal(format!("read catalog_id: {e}")))?,
        provider: OidcProvider::parse_stored(&provider_raw)?,
        issuer: r
            .get(3)
            .map_err(|e| ServerError::Internal(format!("read issuer: {e}")))?,
        subject: r
            .get(4)
            .map_err(|e| ServerError::Internal(format!("read subject: {e}")))?,
        claims: serde_json::from_str(&claims_raw)
            .map_err(|e| ServerError::Internal(format!("corrupt claims_json: {e}")))?,
        set_scope: serde_json::from_str(&scope_raw)
            .map_err(|e| ServerError::Internal(format!("corrupt set_scope_json: {e}")))?,
        created_by: r
            .get(7)
            .map_err(|e| ServerError::Internal(format!("read created_by: {e}")))?,
        created_at: r
            .get(8)
            .map_err(|e| ServerError::Internal(format!("read created_at: {e}")))?,
    })
}

/// Deletes an OIDC binding by `(catalog_id, binding_id)`, returning `false` when absent.
///
/// # Errors
/// Returns `400 invalid_uuid` or `ServerError::Internal`.
pub fn delete_oidc_binding(
    db: &ControlDb,
    catalog_id: &str,
    binding_id: &str,
) -> Result<bool, ServerError> {
    let _ = parse_uuidv7_strict(binding_id)?;
    db.with_conn(|conn| {
        let changed = conn
            .execute(
                "DELETE FROM oidc_bindings WHERE catalog_id = ?1 AND binding_id = ?2",
                params![catalog_id, binding_id],
            )
            .map_err(|e| ServerError::Internal(format!("delete oidc_binding: {e}")))?;
        Ok(changed > 0)
    })
}

/// Validates and deduplicates webhook event subscriptions.
///
/// # Errors
/// Returns `400 invalid_request` if empty, oversized, or containing unknown events.
pub fn validate_webhook_events(raw: &[String]) -> Result<Vec<String>, ServerError> {
    if raw.is_empty() || raw.len() > 16 {
        return Err(ServerError::BadRequest {
            code: "invalid_request",
            message: "events must list 1..=16 supported webhook event names".into(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for ev in raw {
        if !VALID_WEBHOOK_EVENTS.contains(&ev.as_str()) {
            return Err(ServerError::BadRequest {
                code: "invalid_request",
                message: format!("unsupported webhook event {ev}"),
            });
        }
        if seen.insert(ev.clone()) {
            out.push(ev.clone());
        }
    }
    Ok(out)
}

/// Generates a CSPRNG webhook HMAC secret, stores it encrypted write-only, and returns it once.
///
/// # Errors
/// Returns `ServerError::Internal` if CSPRNG, AEAD sealing, or SQLite insert fails.
pub fn insert_webhook(
    db: &ControlDb,
    hub_seed: &Key32,
    catalog_id: &str,
    canonical_url: &str,
    events: &[String],
    created_by: &str,
    now_ms: i64,
) -> Result<WebhookCreatedResp, ServerError> {
    let webhook_id = new_uuid_v7_string()?;
    let created_at = format_utc_rfc3339_ms(now_ms)?;
    let secret_raw: Zeroizing<[u8; 32]> = Zeroizing::new(
        random::bytes().map_err(|e| ServerError::Internal(format!("webhook secret rng: {e}")))?,
    );
    let seal_key = derive_webhook_seal_key(hub_seed);
    let context = ctx(
        "hub-v2-webhook-secret",
        &[catalog_id.as_bytes(), webhook_id.as_bytes()],
    );
    let secret_enc = seal(&seal_key, 1, secret_raw.as_slice(), &context)
        .map_err(|e| ServerError::Internal(format!("seal webhook secret: {e}")))?;
    let events_json = serde_json::to_string(events)
        .map_err(|e| ServerError::Internal(format!("serialize events: {e}")))?;
    let secret_hex = Zeroizing::new(hex_lower(&*secret_raw));

    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO webhooks
             (webhook_id, catalog_id, url, events_json, secret_enc, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                webhook_id,
                catalog_id,
                canonical_url,
                events_json,
                secret_enc,
                created_by,
                created_at
            ],
        )
        .map_err(|e| ServerError::Internal(format!("insert webhook: {e}")))?;
        Ok(())
    })?;

    Ok(WebhookCreatedResp {
        webhook_id,
        catalog_id: catalog_id.to_owned(),
        url: canonical_url.to_owned(),
        events: events.to_vec(),
        secret: secret_hex.to_string(),
        created_by: created_by.to_owned(),
        created_at,
    })
}

/// Lists webhooks without revealing secret material (`GET /v2/catalogs/{id}/webhooks`).
///
/// # Errors
/// Returns `ServerError::Internal` if SQLite query or JSON decode fails.
pub fn list_webhooks_public(
    db: &ControlDb,
    catalog_id: &str,
) -> Result<Vec<WebhookPublicRec>, ServerError> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT webhook_id, catalog_id, url, events_json, created_by, created_at
                 FROM webhooks WHERE catalog_id = ?1 ORDER BY created_at ASC, webhook_id ASC",
            )
            .map_err(|e| ServerError::Internal(format!("prepare list_webhooks_public: {e}")))?;
        let mut rows = stmt
            .query(params![catalog_id])
            .map_err(|e| ServerError::Internal(format!("query webhooks: {e}")))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| ServerError::Internal(format!("read webhook row: {e}")))?
        {
            let events_raw: String = r
                .get(3)
                .map_err(|e| ServerError::Internal(format!("read webhook events: {e}")))?;
            out.push(WebhookPublicRec {
                webhook_id: r
                    .get(0)
                    .map_err(|e| ServerError::Internal(format!("read webhook_id: {e}")))?,
                catalog_id: r
                    .get(1)
                    .map_err(|e| ServerError::Internal(format!("read webhook catalog_id: {e}")))?,
                url: r
                    .get(2)
                    .map_err(|e| ServerError::Internal(format!("read webhook url: {e}")))?,
                events: serde_json::from_str(&events_raw)
                    .map_err(|e| ServerError::Internal(format!("corrupt webhook events: {e}")))?,
                created_by: r
                    .get(4)
                    .map_err(|e| ServerError::Internal(format!("read created_by: {e}")))?,
                created_at: r
                    .get(5)
                    .map_err(|e| ServerError::Internal(format!("read created_at: {e}")))?,
            });
        }
        Ok(out)
    })
}

/// Returns webhook delivery targets subscribed to `event` for `catalog_id`.
///
/// # Errors
/// Returns `ServerError::Internal` if SQLite fails.
pub fn list_webhooks_for_event(
    db: &ControlDb,
    catalog_id: &str,
    event: &str,
) -> Result<Vec<WebhookDeliveryTarget>, ServerError> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT webhook_id, url, events_json, secret_enc
                 FROM webhooks WHERE catalog_id = ?1 ORDER BY webhook_id ASC",
            )
            .map_err(|e| ServerError::Internal(format!("prepare list_webhooks_for_event: {e}")))?;
        let mut rows = stmt
            .query(params![catalog_id])
            .map_err(|e| ServerError::Internal(format!("query delivery targets: {e}")))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| ServerError::Internal(format!("read webhook target: {e}")))?
        {
            let events_raw: String = r
                .get(2)
                .map_err(|e| ServerError::Internal(format!("read events_json: {e}")))?;
            let events: Vec<String> = serde_json::from_str(&events_raw)
                .map_err(|e| ServerError::Internal(format!("corrupt events_json: {e}")))?;
            if events.iter().any(|ev| ev == event) {
                out.push(WebhookDeliveryTarget {
                    webhook_id: r
                        .get(0)
                        .map_err(|e| ServerError::Internal(format!("read webhook_id: {e}")))?,
                    catalog_id: catalog_id.to_owned(),
                    url: r
                        .get(1)
                        .map_err(|e| ServerError::Internal(format!("read webhook url: {e}")))?,
                    secret_enc: r
                        .get(3)
                        .map_err(|e| ServerError::Internal(format!("read secret_enc: {e}")))?,
                });
            }
        }
        Ok(out)
    })
}

/// Deletes a webhook by `(catalog_id, webhook_id)`, returning `false` when absent.
///
/// # Errors
/// Returns `400 invalid_uuid` or `ServerError::Internal`.
pub fn delete_webhook(
    db: &ControlDb,
    catalog_id: &str,
    webhook_id: &str,
) -> Result<bool, ServerError> {
    let _ = parse_uuidv7_strict(webhook_id)?;
    db.with_conn(|conn| {
        let changed = conn
            .execute(
                "DELETE FROM webhooks WHERE catalog_id = ?1 AND webhook_id = ?2",
                params![catalog_id, webhook_id],
            )
            .map_err(|e| ServerError::Internal(format!("delete webhook: {e}")))?;
        Ok(changed > 0)
    })
}

/// Appends one sanitized audit record and prunes older records beyond per-catalog retention cap.
///
/// # Errors
/// Returns `ServerError::Internal` if SQLite insert or prune fails.
#[allow(clippy::too_many_arguments)]
pub fn append_audit(
    db: &ControlDb,
    catalog_id: &str,
    actor_kind: &str,
    actor_id: &str,
    action: &str,
    target_id: Option<&str>,
    status_code: u16,
    now_ms: i64,
) -> Result<(), ServerError> {
    let ts = format_utc_rfc3339_ms(now_ms)?;
    db.with_conn(|conn| {
        insert_and_prune_audit(
            conn,
            catalog_id,
            &ts,
            actor_kind,
            actor_id,
            action,
            target_id,
            i64::from(status_code),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn insert_and_prune_audit(
    conn: &Connection,
    catalog_id: &str,
    timestamp: &str,
    actor_kind: &str,
    actor_id: &str,
    action: &str,
    target_id: Option<&str>,
    status_code: i64,
) -> Result<(), ServerError> {
    conn.execute(
        "INSERT INTO audit_log
         (catalog_id, timestamp, actor_kind, actor_id, action, target_id, status_code)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            catalog_id,
            timestamp,
            actor_kind,
            actor_id,
            action,
            target_id,
            status_code
        ],
    )
    .map_err(|e| ServerError::Internal(format!("insert audit row: {e}")))?;
    let _ = conn.execute(
        "DELETE FROM audit_log
         WHERE catalog_id = ?1 AND seq_id NOT IN (
             SELECT seq_id FROM audit_log WHERE catalog_id = ?1 ORDER BY seq_id DESC LIMIT ?2
         )",
        params![catalog_id, MAX_AUDIT_ROWS_PER_CATALOG],
    );
    Ok(())
}

/// Returns paginated audit events for `catalog_id` ordered ascending by `seq_id`.
///
/// # Errors
/// Returns `ServerError::Internal` if SQLite query fails.
pub fn list_audit(
    db: &ControlDb,
    catalog_id: &str,
    after_seq: u64,
    limit: usize,
) -> Result<Vec<AuditEntryRec>, ServerError> {
    let after_i64 = i64::try_from(after_seq).unwrap_or(i64::MAX);
    let limit_i64 = i64::try_from(limit).unwrap_or(500);
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT seq_id, catalog_id, timestamp, actor_kind, actor_id, action, target_id, status_code
                 FROM audit_log
                 WHERE catalog_id = ?1 AND seq_id > ?2
                 ORDER BY seq_id ASC
                 LIMIT ?3",
            )
            .map_err(|e| ServerError::Internal(format!("prepare list_audit: {e}")))?;
        let mut rows = stmt
            .query(params![catalog_id, after_i64, limit_i64])
            .map_err(|e| ServerError::Internal(format!("query audit_log: {e}")))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| ServerError::Internal(format!("read audit row: {e}")))?
        {
            let status_i64: i64 = r
                .get(7)
                .map_err(|e| ServerError::Internal(format!("read status_code: {e}")))?;
            out.push(AuditEntryRec {
                seq_id: r
                    .get(0)
                    .map_err(|e| ServerError::Internal(format!("read seq_id: {e}")))?,
                catalog_id: r
                    .get(1)
                    .map_err(|e| ServerError::Internal(format!("read catalog_id: {e}")))?,
                timestamp: r
                    .get(2)
                    .map_err(|e| ServerError::Internal(format!("read timestamp: {e}")))?,
                actor_kind: r
                    .get(3)
                    .map_err(|e| ServerError::Internal(format!("read actor_kind: {e}")))?,
                actor_id: r
                    .get(4)
                    .map_err(|e| ServerError::Internal(format!("read actor_id: {e}")))?,
                action: r
                    .get(5)
                    .map_err(|e| ServerError::Internal(format!("read action: {e}")))?,
                target_id: r
                    .get(6)
                    .map_err(|e| ServerError::Internal(format!("read target_id: {e}")))?,
                status_code: u16::try_from(status_i64).unwrap_or(500),
            });
        }
        Ok(out)
    })
}
