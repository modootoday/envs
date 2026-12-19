//! Runtime configuration for the Hub v2 reference server.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use zeroize::Zeroizing;

use envs_crypto::Key32;

use crate::error::ServerError;
use crate::protocol::{decode_lower_hex_fixed, normalize_authority, parse_timestamp_rfc3339_ms};

/// Default request body and sealed blob size cap (`4 MiB`).
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on operator-configured request body limits (`64 MiB`).
pub const HARD_MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
/// Default capacity for the fail-closed replay nonce cache.
pub const DEFAULT_NONCE_CACHE_CAPACITY: usize = 65_536;
/// Default worker thread count for the blocking HTTP/1.1 connection pool.
pub const DEFAULT_WORKER_THREADS: usize = 16;
/// Default allowed request timestamp clock skew (`±60s`).
pub const DEFAULT_CLOCK_SKEW_SECS: i64 = 60;

/// Public verification key for a previous hub key during a key-rotation overlap window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapPublicKey {
    pub key_id: String,
    pub ed25519_pubkey: [u8; 32],
    pub not_after: String,
}

/// Complete server configuration constructed from environment variables or test fixtures.
#[derive(Clone)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub data_root: PathBuf,
    pub hub_id: String,
    pub hub_origin: String,
    pub hub_authority: String,
    pub hub_key_id: String,
    pub hub_ed25519_seed: Key32,
    pub previous_key: Option<OverlapPublicKey>,
    pub max_request_bytes: usize,
    pub allowed_genesis_signers: BTreeSet<String>,
    pub internal_refresh_secret: Option<Zeroizing<String>>,
    pub nonce_cache_capacity: usize,
    pub worker_threads: usize,
    pub clock_skew_secs: i64,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("data_root", &self.data_root)
            .field("hub_id", &self.hub_id)
            .field("hub_origin", &self.hub_origin)
            .field("hub_authority", &self.hub_authority)
            .field("hub_key_id", &self.hub_key_id)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("nonce_cache_capacity", &self.nonce_cache_capacity)
            .field("worker_threads", &self.worker_threads)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .field(
                "has_internal_refresh_secret",
                &self.internal_refresh_secret.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// Extracts the normalized `host_authority` from an `http://` or `https://` origin string.
    ///
    /// # Errors
    /// Returns `ServerError::BadRequest` when the origin scheme or authority is invalid.
    pub fn authority_from_origin(origin: &str) -> Result<String, ServerError> {
        let rest = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .ok_or_else(|| ServerError::BadRequest {
                code: "invalid_origin",
                message: "hub_origin must start with https:// or http://".into(),
            })?;
        normalize_authority(rest).map_err(Into::into)
    }

    /// Parses process configuration from `ENVS_*` environment variables.
    ///
    /// # Errors
    /// Returns a configuration error if any required setting or key hex is malformed or missing.
    pub fn from_env() -> Result<Self, ServerError> {
        let bind_addr = match std::env::var("ENVS_BIND_ADDR") {
            Ok(v) if !v.is_empty() => v,
            _ => {
                let port = std::env::var("PORT").unwrap_or_else(|_| "3711".into());
                format!("0.0.0.0:{port}")
            }
        };
        let data_root = PathBuf::from(
            std::env::var("ENVS_DATA_DIR")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "/data".into()),
        );
        let hub_id = std::env::var("ENVS_HUB_ID")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "hub-local-1".into());
        let hub_origin = std::env::var("ENVS_HUB_ORIGIN")
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| ServerError::Internal("ENVS_HUB_ORIGIN is required".into()))?;
        let hub_authority = Self::authority_from_origin(&hub_origin)?;
        let hub_key_id = std::env::var("ENVS_HUB_KEY_ID")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "hub-k1".into());
        let seed_hex = Zeroizing::new(
            std::env::var("ENVS_HUB_ED25519_SEED_HEX")
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    ServerError::Internal("ENVS_HUB_ED25519_SEED_HEX is required".into())
                })?,
        );
        let seed_bytes = Zeroizing::new(decode_lower_hex_fixed(&seed_hex)?);
        let hub_ed25519_seed = Key32::from_bytes(*seed_bytes);

        let max_request_bytes = parse_usize_env(
            "ENVS_MAX_REQUEST_BYTES",
            DEFAULT_MAX_REQUEST_BYTES,
            1024,
            HARD_MAX_REQUEST_BYTES,
        )?;
        let nonce_cache_capacity = parse_usize_env(
            "ENVS_NONCE_CACHE_CAPACITY",
            DEFAULT_NONCE_CACHE_CAPACITY,
            16,
            1_048_576,
        )?;
        let worker_threads =
            parse_usize_env("ENVS_WORKER_THREADS", DEFAULT_WORKER_THREADS, 1, 256)?;
        let allowed_genesis_signers = std::env::var("ENVS_ALLOWED_GENESIS_SIGNERS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let internal_refresh_secret = std::env::var("ENVS_V2_INTERNAL_SECRET")
            .ok()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        let previous_key = parse_overlap_key_from_env()?;

        Ok(Self {
            bind_addr,
            data_root,
            hub_id,
            hub_origin,
            hub_authority,
            hub_key_id,
            hub_ed25519_seed,
            previous_key,
            max_request_bytes,
            allowed_genesis_signers,
            internal_refresh_secret,
            nonce_cache_capacity,
            worker_threads,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
        })
    }
}

fn parse_usize_env(
    name: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ServerError> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed: usize = raw
                .trim()
                .parse()
                .map_err(|_| ServerError::Internal("invalid numeric configuration".into()))?;
            Ok(parsed.clamp(min, max))
        }
        _ => Ok(default),
    }
}

fn parse_overlap_key_from_env() -> Result<Option<OverlapPublicKey>, ServerError> {
    let key_id = std::env::var("ENVS_HUB_PREV_KEY_ID").unwrap_or_default();
    let pub_hex = std::env::var("ENVS_HUB_PREV_PUBKEY_HEX").unwrap_or_default();
    let not_after = std::env::var("ENVS_HUB_PREV_NOT_AFTER").unwrap_or_default();
    if key_id.is_empty() && pub_hex.is_empty() && not_after.is_empty() {
        return Ok(None);
    }
    if key_id.is_empty() || pub_hex.is_empty() || not_after.is_empty() {
        return Err(ServerError::Internal(
            "partial previous hub key configuration".into(),
        ));
    }
    let ed25519_pubkey: [u8; 32] = decode_lower_hex_fixed(&pub_hex)?;
    let _ = parse_timestamp_rfc3339_ms(&not_after)?;
    Ok(Some(OverlapPublicKey {
        key_id,
        ed25519_pubkey,
        not_after,
    }))
}
