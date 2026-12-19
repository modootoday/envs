//! Request header validation, strict Ed25519 verification, and internal proxy secret check.

use std::collections::BTreeMap;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::nonce::NonceStore;
use crate::protocol::{
    RequestSignParams, normalize_authority, parse_timestamp_rfc3339_ms, validate_nonce,
    verify_request_signature,
};
use crate::storage::ControlDb;

/// Parsed canonical Hub v2 authentication headers from an incoming HTTP request.
#[derive(Debug, Clone, Copy)]
pub struct ParsedAuthHeaders<'a> {
    pub signer: &'a str,
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub signature: &'a str,
    pub host_authority: &'a str,
}

/// Validates presence, format, `Host` authority pin, and clock-skew tolerance for `hub-v2-req`
/// authentication headers prior to public-key lookup.
///
/// # Errors
/// Returns `400` or `401` when required headers are missing, malformed, target a different host,
/// or exceed the allowed clock skew window.
pub fn parse_and_check_headers<'a>(
    headers: &'a BTreeMap<String, String>,
    config: &ServerConfig,
    now_ms: i64,
) -> Result<ParsedAuthHeaders<'a>, ServerError> {
    let raw_host = headers
        .get("host")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ServerError::BadRequest {
            code: "invalid_request",
            message: "missing Host header".into(),
        })?;
    let host_authority = normalize_authority(raw_host)?;
    if host_authority != config.hub_authority {
        return Err(ServerError::Unauthorized {
            code: "unauthorized",
            message: "Host authority does not match hub origin".into(),
        });
    }

    let signer = require_auth_header(headers, "x-envs-signer")?;
    if signer.len() != 52 || !signer.bytes().all(is_lower_base32) {
        return Err(ServerError::Unauthorized {
            code: "unauthorized",
            message: "invalid X-Envs-Signer fingerprint format".into(),
        });
    }
    let timestamp = require_auth_header(headers, "x-envs-timestamp")?;
    let nonce = require_auth_header(headers, "x-envs-nonce")?;
    let signature = require_auth_header(headers, "x-envs-signature")?;

    let _ = validate_nonce(nonce)?;
    let ts_ms = parse_timestamp_rfc3339_ms(timestamp)?;
    let max_skew_ms = u64::try_from(config.clock_skew_secs.max(0))
        .unwrap_or(60)
        .saturating_mul(1000);
    if now_ms.abs_diff(ts_ms) > max_skew_ms {
        return Err(ServerError::Unauthorized {
            code: "expired_timestamp",
            message: "X-Envs-Timestamp outside allowed clock skew window".into(),
        });
    }

    Ok(ParsedAuthHeaders {
        signer,
        timestamp,
        nonce,
        signature,
        host_authority: raw_host,
    })
}

/// Target request metadata passed into `verify_signed_and_record_nonce`.
#[derive(Debug, Clone, Copy)]
pub struct VerifyRequest<'a> {
    pub ed25519_public: &'a [u8; 32],
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body_sha256: &'a [u8; 32],
    pub catalog_id: Option<&'a str>,
    pub now_ms: i64,
    pub durable_nonce: bool,
}

/// Verifies strict RFC 8032 Ed25519 request signature WITHOUT mutating `NonceStore`.
///
/// Use before expensive or gated checks; record the nonce afterwards via `record_verified_nonce`.
///
/// # Errors
/// Returns `400` or `401` on malformed inputs or signature failure.
pub fn verify_signature_only(
    auth: ParsedAuthHeaders<'_>,
    req: &VerifyRequest<'_>,
) -> Result<(), ServerError> {
    let params = RequestSignParams {
        host_authority: auth.host_authority,
        method: req.method,
        path: req.path,
        query: req.query,
        body_sha256: req.body_sha256,
        timestamp: auth.timestamp,
        nonce: auth.nonce,
        catalog_id: req.catalog_id,
    };
    verify_request_signature(req.ed25519_public, &params, auth.signature)?;
    Ok(())
}

/// Records an already-verified request's nonce in `NonceStore`.
///
/// # Errors
/// Returns `401 replayed_nonce` on duplicate use or `503 nonce_cache_saturated` when full.
pub fn record_verified_nonce(
    control_db: &ControlDb,
    nonce_store: &NonceStore,
    auth: ParsedAuthHeaders<'_>,
    now_ms: i64,
    durable_nonce: bool,
) -> Result<(), ServerError> {
    nonce_store.check_and_record(control_db, auth.signer, auth.nonce, now_ms, durable_nonce)
}

/// Verifies strict RFC 8032 Ed25519 request signature and records the nonce in `NonceStore`.
///
/// The nonce is recorded ONLY after the signature passes so unauthenticated callers cannot
/// exhaust nonce cache capacity.
///
/// # Errors
/// Returns `400`, `401`, or `503` on signature failure, replay, or nonce cache saturation.
pub fn verify_signed_and_record_nonce(
    control_db: &ControlDb,
    nonce_store: &NonceStore,
    auth: ParsedAuthHeaders<'_>,
    req: &VerifyRequest<'_>,
) -> Result<(), ServerError> {
    verify_signature_only(auth, req)?;
    record_verified_nonce(control_db, nonce_store, auth, req.now_ms, req.durable_nonce)
}

/// Constant-time verification of `X-Envs-Internal-Secret` for reverse-proxy gated routes.
#[must_use]
pub fn has_valid_internal_secret(
    configured: Option<&Zeroizing<String>>,
    headers: &BTreeMap<String, String>,
) -> bool {
    let Some(expected) = configured else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    let Some(provided) = headers.get("x-envs-internal-secret") else {
        return false;
    };
    expected.len() == provided.len() && bool::from(expected.as_bytes().ct_eq(provided.as_bytes()))
}

fn require_auth_header<'a>(
    headers: &'a BTreeMap<String, String>,
    name: &str,
) -> Result<&'a str, ServerError> {
    headers
        .get(name)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ServerError::Unauthorized {
            code: "unauthorized",
            message: format!("missing required {name} header"),
        })
}

const fn is_lower_base32(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'2'..=b'7')
}
