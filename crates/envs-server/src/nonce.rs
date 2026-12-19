//! Bounded fail-closed request nonce replay store with durable SQLite backing for mutating
//! control-plane endpoints (`docs/protocol/hub-v2.md` section 3.3).

use std::collections::HashMap;
use std::sync::Mutex;

use crate::error::ServerError;
use crate::storage::ControlDb;

/// Minimum nonce retention window (`120s`, covering full `±60s` clock skew).
pub const MIN_NONCE_TTL_MS: i64 = 120_000;

/// Bounded in-memory replay cache paired with optional `control.sqlite` durable persistence.
#[derive(Debug)]
pub struct NonceStore {
    capacity: usize,
    ttl_ms: i64,
    seen: Mutex<HashMap<(String, String), i64>>,
}

impl NonceStore {
    /// Creates a fail-closed nonce store enforcing `ttl_ms >= 120_000`.
    #[must_use]
    pub fn new(capacity: usize, ttl_ms: i64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms: ttl_ms.max(MIN_NONCE_TTL_MS),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Preloads unexpired durable nonces from `control.sqlite` after restart.
    ///
    /// # Errors
    /// Returns `ServerError` when reading SQLite fails or active durable nonces exceed capacity.
    pub fn load_durable(&self, control_db: &ControlDb, now_ms: i64) -> Result<(), ServerError> {
        let rows = control_db.load_active_nonces(now_ms)?;
        let mut guard = self
            .seen
            .lock()
            .map_err(|_| ServerError::Internal("nonce store mutex poisoned".into()))?;
        if rows.len() > self.capacity {
            return Err(ServerError::ServiceUnavailable {
                code: "nonce_cache_saturated",
                message: "durable nonce count exceeds cache capacity".into(),
                retry_after_secs: Some(60),
            });
        }
        for (signer, nonce, expires_at_ms) in rows {
            guard.insert((signer, nonce), expires_at_ms);
        }
        Ok(())
    }

    /// Verifies nonce freshness and atomically records `(signer_fp, nonce)`.
    ///
    /// Evicts ONLY expired entries (`expires_at_ms <= now_ms`). When full with live entries,
    /// fails closed with `503 nonce_cache_saturated`.
    ///
    /// # Errors
    /// Returns `401 replayed_nonce` on duplicate use or `503 nonce_cache_saturated` when full.
    pub fn check_and_record(
        &self,
        control_db: &ControlDb,
        signer_fp: &str,
        nonce: &str,
        now_ms: i64,
        durable: bool,
    ) -> Result<(), ServerError> {
        let mut guard = self
            .seen
            .lock()
            .map_err(|_| ServerError::Internal("nonce store mutex poisoned".into()))?;
        guard.retain(|_, exp| *exp > now_ms);

        let key = (signer_fp.to_owned(), nonce.to_owned());
        if guard.contains_key(&key) {
            return Err(ServerError::Unauthorized {
                code: "replayed_nonce",
                message: "request nonce has already been used".into(),
            });
        }
        if guard.len() >= self.capacity {
            return Err(ServerError::ServiceUnavailable {
                code: "nonce_cache_saturated",
                message: "replay cache capacity reached; retry shortly".into(),
                retry_after_secs: Some(30),
            });
        }
        let expires_at_ms = now_utc_expiry(now_ms, self.ttl_ms)?;
        if durable {
            let inserted =
                control_db.insert_durable_nonce(signer_fp, nonce, expires_at_ms, now_ms)?;
            if !inserted {
                guard.insert(key, expires_at_ms);
                return Err(ServerError::Unauthorized {
                    code: "replayed_nonce",
                    message: "request nonce has already been used".into(),
                });
            }
        }
        guard.insert(key, expires_at_ms);
        Ok(())
    }
}

fn now_utc_expiry(now_ms: i64, ttl_ms: i64) -> Result<i64, ServerError> {
    now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| ServerError::Internal("nonce expiry timestamp overflow".into()))
}
