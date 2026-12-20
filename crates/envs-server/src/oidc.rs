//! OIDC workload token verification, provider binding validation, and JWKS caching (§6).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::signature::{ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use envs_core::op::Uuid;
use envs_crypto::identity::verify as verify_ed25519;

use crate::error::ServerError;
use crate::outbound::{OutboundHttp, validate_https_url};
use crate::protocol::parse_uuidv7_strict;

const MAX_JWT_BYTES: usize = 16 * 1024;
const MAX_SET_SCOPE: usize = 256;
const MAX_OIDC_HTTP_BYTES: usize = 256 * 1024;
const OIDC_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const JWT_CLOCK_SKEW_SECS: i64 = 30;
const CF_FEDERATED_MAX_LIFETIME_SECS: i64 = 300;
const JWKS_DEFAULT_TTL_MS: i64 = 300_000;
const JWKS_MIN_TTL_MS: i64 = 60_000;
const JWKS_MAX_TTL_MS: i64 = 3_600_000;
const JWKS_REFRESH_COOLDOWN_MS: i64 = 30_000;

/// Supported OIDC provider profiles (`docs/protocol/hub-v2.md` section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcProvider {
    CloudflareOidc,
    CloudflareFederated,
    GithubActions,
    Generic,
}

impl OidcProvider {
    /// Returns the canonical snake-case database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudflareOidc => "cloudflare_oidc",
            Self::CloudflareFederated => "cloudflare_federated",
            Self::GithubActions => "github_actions",
            Self::Generic => "generic",
        }
    }

    /// Parses a stored snake-case provider string.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if an unknown provider name is read from SQLite.
    pub fn parse_stored(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "cloudflare_oidc" => Ok(Self::CloudflareOidc),
            "cloudflare_federated" => Ok(Self::CloudflareFederated),
            "github_actions" => Ok(Self::GithubActions),
            "generic" => Ok(Self::Generic),
            other => Err(ServerError::Internal(format!(
                "unknown stored oidc provider {other}"
            ))),
        }
    }
}

/// Persisted OIDC workload binding configured by a catalog owner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcBindingRec {
    pub binding_id: String,
    pub catalog_id: String,
    pub provider: OidcProvider,
    pub issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub claims: BTreeMap<String, String>,
    pub set_scope: Vec<String>,
    pub created_by: String,
    pub created_at: String,
}

/// Request payload to create an OIDC binding (`POST /v2/catalogs/{id}/oidc-bindings`).
#[derive(Debug, Clone, Deserialize)]
pub struct CreateOidcBindingInput {
    pub provider: OidcProvider,
    pub issuer: String,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub claims: BTreeMap<String, String>,
    pub set_scope: Vec<String>,
}

/// Validated canonical OIDC binding ready for persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOidcBinding {
    pub provider: OidcProvider,
    pub issuer: String,
    pub subject: Option<String>,
    pub claims: BTreeMap<String, String>,
    pub set_scope: Vec<String>,
}

/// Verified machine workload identity and permitted catalog set UUIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcCaller {
    pub binding_id: String,
    pub issuer: String,
    pub subject: Option<String>,
    pub allowed_sets: BTreeSet<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JwtAlg {
    Rs256,
    Es256,
    EdDsa,
}

#[derive(Debug, Clone)]
enum JwkMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256 { point_uncompressed: Vec<u8> },
    Ed25519 { pubkey: [u8; 32] },
}

#[derive(Debug, Clone)]
struct JwkEntry {
    kid: Option<String>,
    alg: Option<String>,
    material: JwkMaterial,
}

impl JwtAlg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
        }
    }
}

#[derive(Debug, Clone)]
struct CachedJwks {
    jwks_uri: Option<String>,
    expires_at_ms: i64,
    last_refresh_ms: i64,
    keys: Vec<JwkEntry>,
}

/// Validates provider profile, HTTPS issuer, and canonical `UUIDv7` `set_scope`.
///
/// # Errors
/// Returns `400 ssrf_blocked` or `400 invalid_request` / `invalid_uuid` when validation fails.
pub fn validate_oidc_binding_input(
    input: &CreateOidcBindingInput,
    outbound: &dyn OutboundHttp,
) -> Result<ValidatedOidcBinding, ServerError> {
    if input.issuer.contains('?') || input.issuer.contains('#') {
        return Err(ServerError::BadRequest {
            code: "invalid_request",
            message: "OIDC issuer must not include query or fragment".into(),
        });
    }
    let normalized = outbound.validate_registration_url(&input.issuer)?;
    let issuer = normalized.trim_end_matches('/').to_owned();
    let subject = input
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    validate_provider_profile(input.provider, &issuer, subject.as_deref(), &input.claims)?;
    let set_scope = normalize_set_scope(&input.set_scope)?;

    Ok(ValidatedOidcBinding {
        provider: input.provider,
        issuer,
        subject,
        claims: input.claims.clone(),
        set_scope,
    })
}

fn validate_provider_profile(
    provider: OidcProvider,
    issuer: &str,
    subject: Option<&str>,
    claims: &BTreeMap<String, String>,
) -> Result<(), ServerError> {
    match provider {
        OidcProvider::CloudflareOidc => {
            let acc = issuer
                .strip_prefix("https://oidc.cloudflare.com/accounts/")
                .filter(|s| !s.is_empty() && !s.contains('/'))
                .ok_or_else(|| bad_binding("cloudflare_oidc issuer must be https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>"))?;
            let _ = acc;
            require_worker_subject(subject)
        }
        OidcProvider::CloudflareFederated => {
            let rest = issuer
                .strip_prefix("https://oidc.cloudflare.com/accounts/")
                .and_then(|s| s.strip_suffix("/federated"))
                .filter(|s| !s.is_empty() && !s.contains('/'))
                .ok_or_else(|| bad_binding("cloudflare_federated issuer must be https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>/federated"))?;
            let _ = rest;
            require_worker_subject(subject)
        }
        OidcProvider::GithubActions => {
            if issuer != "https://token.actions.githubusercontent.com" {
                return Err(bad_binding(
                    "github_actions issuer must be https://token.actions.githubusercontent.com",
                ));
            }
            for digit_key in ["repository_id", "repository_owner_id"] {
                let val = claims
                    .get(digit_key)
                    .map(String::as_str)
                    .unwrap_or_default();
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad_binding(&format!(
                        "github_actions requires numeric {digit_key} claim"
                    )));
                }
            }
            let wf = claims
                .get("job_workflow_ref")
                .map(String::as_str)
                .unwrap_or_default();
            if wf.is_empty() || wf.contains('*') {
                return Err(bad_binding(
                    "github_actions requires exact non-empty job_workflow_ref claim",
                ));
            }
            Ok(())
        }
        OidcProvider::Generic => {
            let sub = subject.ok_or_else(|| bad_binding("generic OIDC requires exact subject"))?;
            if sub.contains('*') {
                return Err(bad_binding("wildcards are not permitted in OIDC subject"));
            }
            Ok(())
        }
    }
}

fn require_worker_subject(subject: Option<&str>) -> Result<(), ServerError> {
    let sub =
        subject.ok_or_else(|| bad_binding("Cloudflare OIDC binding requires exact subject"))?;
    if !sub.starts_with("worker:") || sub.contains('*') || sub.len() <= "worker:".len() {
        return Err(bad_binding(
            "Cloudflare OIDC subject must be exact worker:<ID> without wildcards",
        ));
    }
    Ok(())
}

fn bad_binding(msg: &str) -> ServerError {
    ServerError::BadRequest {
        code: "invalid_request",
        message: msg.to_owned(),
    }
}

fn normalize_set_scope(raw: &[String]) -> Result<Vec<String>, ServerError> {
    if raw.is_empty() || raw.len() > MAX_SET_SCOPE {
        return Err(ServerError::BadRequest {
            code: "invalid_request",
            message: "set_scope must contain 1..=256 canonical UUIDv7 set ids".into(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for id in raw {
        let _ = parse_uuidv7_strict(id)?;
        if seen.insert(id.clone()) {
            out.push(id.clone());
        }
    }
    Ok(out)
}

/// Thread-safe OIDC discovery, bounded JWKS cache, and JWS verifier.
#[derive(Debug)]
pub struct OidcVerifier {
    outbound: Arc<dyn OutboundHttp>,
    jwks_cache: Mutex<HashMap<String, CachedJwks>>,
}

impl OidcVerifier {
    /// Creates a new OIDC verifier backed by `outbound`.
    #[must_use]
    pub fn new(outbound: Arc<dyn OutboundHttp>) -> Self {
        Self {
            outbound,
            jwks_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Exposes the underlying outbound HTTP client for registration-time URL verification.
    #[must_use]
    pub fn outbound(&self) -> &dyn OutboundHttp {
        &*self.outbound
    }

    /// Verifies `token` for `catalog_id` against `hub_origin` and configured catalog `bindings`.
    ///
    /// # Errors
    /// Returns `401 invalid_oidc_token` or `403 forbidden` when JWT or claim verification fails.
    pub fn verify_token(
        &self,
        token: &str,
        hub_origin: &str,
        catalog_id: &str,
        bindings: &[OidcBindingRec],
        now_ms: i64,
    ) -> Result<VerifiedOidcCaller, ServerError> {
        let parsed = parse_and_validate_jwt_claims(token, hub_origin, catalog_id, now_ms)?;
        let matching = match_bindings(&parsed, bindings)?;
        let issuer = &matching[0].issuer;

        self.verify_with_cached_jwks(
            issuer,
            parsed.alg,
            parsed.kid.as_deref(),
            parsed.signing_input.as_bytes(),
            &parsed.signature,
            now_ms,
        )?;

        let mut allowed_sets = BTreeSet::new();
        for b in &matching {
            for set_id in &b.set_scope {
                let uuid = parse_uuidv7_strict(set_id)?;
                allowed_sets.insert(uuid);
            }
        }
        Ok(VerifiedOidcCaller {
            binding_id: matching[0].binding_id.clone(),
            issuer: issuer.clone(),
            subject: parsed.sub,
            allowed_sets,
        })
    }

    fn verify_with_cached_jwks(
        &self,
        issuer: &str,
        alg: JwtAlg,
        kid: Option<&str>,
        signing_input: &[u8],
        signature: &[u8],
        now_ms: i64,
    ) -> Result<(), ServerError> {
        let (keys, cached_uri, needs_refresh, can_force_refresh) =
            self.inspect_cache(issuer, kid, now_ms)?;

        if !needs_refresh && verify_against_keys(&keys, alg, kid, signing_input, signature) {
            return Ok(());
        }
        if !can_force_refresh {
            return Err(ServerError::InvalidOidcToken(
                "no matching OIDC signing key verified token signature".into(),
            ));
        }

        let refreshed = self.fetch_and_store_jwks(issuer, cached_uri.as_deref(), now_ms)?;
        if verify_against_keys(&refreshed, alg, kid, signing_input, signature) {
            Ok(())
        } else {
            Err(ServerError::InvalidOidcToken(
                "OIDC JWT signature verification failed".into(),
            ))
        }
    }

    fn inspect_cache(
        &self,
        issuer: &str,
        kid: Option<&str>,
        now_ms: i64,
    ) -> Result<(Vec<JwkEntry>, Option<String>, bool, bool), ServerError> {
        let guard = self
            .jwks_cache
            .lock()
            .map_err(|_| ServerError::Internal("oidc jwks mutex poisoned".into()))?;
        let Some(cached) = guard.get(issuer) else {
            return Ok((Vec::new(), None, true, true));
        };
        let expired = now_ms >= cached.expires_at_ms;
        let kid_missing =
            kid.is_some_and(|want| !cached.keys.iter().any(|k| k.kid.as_deref() == Some(want)));
        let cooldown_ok = now_ms.saturating_sub(cached.last_refresh_ms) >= JWKS_REFRESH_COOLDOWN_MS;
        let needs_refresh = cached.keys.is_empty() || expired || kid_missing;
        let can_force = cooldown_ok && needs_refresh;
        Ok((
            cached.keys.clone(),
            cached.jwks_uri.clone(),
            needs_refresh,
            can_force,
        ))
    }

    fn try_claim_refresh(
        &self,
        issuer: &str,
        known_uri: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<Vec<JwkEntry>>, ServerError> {
        let mut guard = self
            .jwks_cache
            .lock()
            .map_err(|_| ServerError::Internal("oidc jwks mutex poisoned".into()))?;
        if let Some(entry) = guard.get_mut(issuer) {
            if now_ms.saturating_sub(entry.last_refresh_ms) < JWKS_REFRESH_COOLDOWN_MS {
                return Ok(Some(entry.keys.clone()));
            }
            entry.last_refresh_ms = now_ms;
            return Ok(None);
        }
        guard.insert(
            issuer.to_owned(),
            CachedJwks {
                jwks_uri: known_uri.map(str::to_owned),
                expires_at_ms: 0,
                last_refresh_ms: now_ms,
                keys: Vec::new(),
            },
        );
        Ok(None)
    }

    fn fetch_and_store_jwks(
        &self,
        issuer: &str,
        known_uri: Option<&str>,
        now_ms: i64,
    ) -> Result<Vec<JwkEntry>, ServerError> {
        if let Some(cached_keys) = self.try_claim_refresh(issuer, known_uri, now_ms)? {
            return Ok(cached_keys);
        }
        let jwks_uri = match known_uri {
            Some(uri) => {
                let _ = self.outbound.validate_registration_url(uri)?;
                uri.to_owned()
            }
            None => self.discover_jwks_uri(issuer)?,
        };
        let resp = self
            .outbound
            .get(&jwks_uri, MAX_OIDC_HTTP_BYTES, OIDC_HTTP_TIMEOUT)?;
        if !(200..300).contains(&resp.status) {
            return Err(ServerError::InvalidOidcToken(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status
            )));
        }
        let doc: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| ServerError::InvalidOidcToken("invalid JWKS JSON document".into()))?;
        let keys = parse_jwks_keys(&doc)?;
        let ttl_ms = parse_cache_ttl_ms(resp.headers.get("cache-control").map(String::as_str));

        let mut guard = self
            .jwks_cache
            .lock()
            .map_err(|_| ServerError::Internal("oidc jwks mutex poisoned".into()))?;
        guard.insert(
            issuer.to_owned(),
            CachedJwks {
                jwks_uri: Some(jwks_uri),
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                last_refresh_ms: now_ms,
                keys: keys.clone(),
            },
        );
        Ok(keys)
    }

    fn discover_jwks_uri(&self, issuer: &str) -> Result<String, ServerError> {
        let discovery_url = format!("{issuer}/.well-known/openid-configuration");
        let resp = self
            .outbound
            .get(&discovery_url, MAX_OIDC_HTTP_BYTES, OIDC_HTTP_TIMEOUT)?;
        if !(200..300).contains(&resp.status) {
            return Err(ServerError::InvalidOidcToken(format!(
                "OIDC discovery returned HTTP {}",
                resp.status
            )));
        }
        let doc: Value = serde_json::from_slice(&resp.body).map_err(|_| {
            ServerError::InvalidOidcToken("invalid OIDC discovery JSON document".into())
        })?;
        let doc_iss = doc
            .get("issuer")
            .and_then(Value::as_str)
            .map(|s| s.trim_end_matches('/'))
            .ok_or_else(|| ServerError::InvalidOidcToken("discovery missing issuer".into()))?;
        if doc_iss != issuer {
            return Err(ServerError::InvalidOidcToken(
                "discovery issuer mismatch".into(),
            ));
        }
        let raw_jwks = doc
            .get("jwks_uri")
            .and_then(Value::as_str)
            .ok_or_else(|| ServerError::InvalidOidcToken("discovery missing jwks_uri".into()))?;
        let _ = validate_https_url(raw_jwks)?;
        self.outbound.validate_registration_url(raw_jwks)
    }
}

struct ParsedJwt {
    alg: JwtAlg,
    kid: Option<String>,
    iss: String,
    sub: Option<String>,
    exp: i64,
    iat: Option<i64>,
    now_secs: i64,
    claims: serde_json::Map<String, Value>,
    signing_input: String,
    signature: Vec<u8>,
}

fn parse_and_validate_jwt_claims(
    token: &str,
    hub_origin: &str,
    catalog_id: &str,
    now_ms: i64,
) -> Result<ParsedJwt, ServerError> {
    if token.is_empty() || token.len() > MAX_JWT_BYTES || token.bytes().any(|b| b <= 0x20) {
        return Err(ServerError::InvalidOidcToken(
            "malformed or oversized OIDC bearer token".into(),
        ));
    }
    let mut parts = token.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ServerError::InvalidOidcToken(
            "OIDC JWT must have exactly 3 segments".into(),
        ));
    };

    let (alg, kid) = parse_jwt_header(hdr_b64)?;

    let pay_bytes = B64URL
        .decode(pay_b64.as_bytes())
        .map_err(|_| ServerError::InvalidOidcToken("invalid JWT payload base64url".into()))?;
    let claims: serde_json::Map<String, Value> = serde_json::from_slice(&pay_bytes)
        .map_err(|_| ServerError::InvalidOidcToken("JWT payload must be a JSON object".into()))?;
    let signature = B64URL
        .decode(sig_b64.as_bytes())
        .map_err(|_| ServerError::InvalidOidcToken("invalid JWT signature base64url".into()))?;

    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .map(|s| s.trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ServerError::InvalidOidcToken("JWT missing iss claim".into()))?;

    let expected_aud = format!(
        "{}/v2/catalogs/{catalog_id}",
        hub_origin.trim_end_matches('/')
    );
    if !audience_matches(claims.get("aud"), &expected_aud) {
        return Err(ServerError::InvalidOidcToken(
            "JWT aud does not match target catalog".into(),
        ));
    }

    let now_secs = now_ms.div_euclid(1000);
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| ServerError::InvalidOidcToken("JWT missing integer exp claim".into()))?;
    if now_secs > exp.saturating_add(JWT_CLOCK_SKEW_SECS) {
        return Err(ServerError::InvalidOidcToken("OIDC JWT is expired".into()));
    }
    if let Some(nbf_val) = claims.get("nbf") {
        let nbf = nbf_val
            .as_i64()
            .ok_or_else(|| ServerError::InvalidOidcToken("JWT nbf must be an integer".into()))?;
        if now_secs.saturating_add(JWT_CLOCK_SKEW_SECS) < nbf {
            return Err(ServerError::InvalidOidcToken(
                "OIDC JWT is not yet valid".into(),
            ));
        }
    }
    let iat =
        match claims.get("iat") {
            Some(v) => Some(v.as_i64().ok_or_else(|| {
                ServerError::InvalidOidcToken("JWT iat must be an integer".into())
            })?),
            None => None,
        };
    let sub = claims.get("sub").and_then(Value::as_str).map(str::to_owned);

    Ok(ParsedJwt {
        alg,
        kid,
        iss,
        sub,
        exp,
        iat,
        now_secs,
        claims,
        signing_input: format!("{hdr_b64}.{pay_b64}"),
        signature,
    })
}

fn parse_jwt_header(hdr_b64: &str) -> Result<(JwtAlg, Option<String>), ServerError> {
    let hdr_bytes = B64URL
        .decode(hdr_b64.as_bytes())
        .map_err(|_| ServerError::InvalidOidcToken("invalid JWT header base64url".into()))?;
    let hdr: Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| ServerError::InvalidOidcToken("invalid JWT header JSON".into()))?;
    let alg = match hdr.get("alg").and_then(Value::as_str) {
        Some("RS256") => JwtAlg::Rs256,
        Some("ES256") => JwtAlg::Es256,
        Some("EdDSA") => JwtAlg::EdDsa,
        _ => {
            return Err(ServerError::InvalidOidcToken(
                "unsupported or forbidden JWT signing algorithm".into(),
            ));
        }
    };
    if hdr.get("crit").is_some_and(|v| !v.is_null()) {
        return Err(ServerError::InvalidOidcToken(
            "critical JWT header extensions are unsupported".into(),
        ));
    }
    let kid = match hdr.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => {
            return Err(ServerError::InvalidOidcToken(
                "JWT header kid must be a non-empty string".into(),
            ));
        }
    };
    Ok((alg, kid))
}

fn audience_matches(aud: Option<&Value>, expected: &str) -> bool {
    match aud {
        Some(Value::String(s)) => s == expected,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

fn match_bindings<'a>(
    jwt: &ParsedJwt,
    bindings: &'a [OidcBindingRec],
) -> Result<Vec<&'a OidcBindingRec>, ServerError> {
    let mut matched = Vec::new();
    let mut federated_err: Option<ServerError> = None;
    for b in bindings {
        if b.issuer != jwt.iss {
            continue;
        }
        if let Some(req_sub) = &b.subject
            && jwt.sub.as_deref() != Some(req_sub.as_str())
        {
            continue;
        }
        let claims_ok = b
            .claims
            .iter()
            .all(|(k, v)| jwt.claims.get(k).and_then(Value::as_str) == Some(v.as_str()));
        if !claims_ok {
            continue;
        }
        if b.provider == OidcProvider::CloudflareFederated
            && let Err(err) = check_federated_lifetime(jwt)
        {
            federated_err.get_or_insert(err);
            continue;
        }
        matched.push(b);
    }
    if matched.is_empty() {
        return Err(federated_err.unwrap_or_else(|| ServerError::Forbidden {
            code: "forbidden",
            message: "no matching OIDC workload binding for this catalog".into(),
        }));
    }
    Ok(matched)
}

fn check_federated_lifetime(jwt: &ParsedJwt) -> Result<(), ServerError> {
    let Some(iat) = jwt.iat else {
        return Err(ServerError::InvalidOidcToken(
            "Cloudflare federated OIDC token requires integer iat claim".into(),
        ));
    };
    if iat > jwt.now_secs.saturating_add(JWT_CLOCK_SKEW_SECS) {
        return Err(ServerError::InvalidOidcToken(
            "Cloudflare federated OIDC token iat is in the future".into(),
        ));
    }
    if jwt.exp < iat || jwt.exp.saturating_sub(iat) > CF_FEDERATED_MAX_LIFETIME_SECS {
        return Err(ServerError::InvalidOidcToken(
            "Cloudflare federated OIDC token lifetime exceeds 300s".into(),
        ));
    }
    Ok(())
}

fn parse_cache_ttl_ms(cache_control: Option<&str>) -> i64 {
    let Some(header) = cache_control else {
        return JWKS_DEFAULT_TTL_MS;
    };
    for part in header.split(',') {
        let trimmed = part.trim().to_ascii_lowercase();
        if let Some(val) = trimmed.strip_prefix("max-age=")
            && let Ok(secs) = val.parse::<i64>()
        {
            return secs
                .saturating_mul(1000)
                .clamp(JWKS_MIN_TTL_MS, JWKS_MAX_TTL_MS);
        }
    }
    JWKS_DEFAULT_TTL_MS
}

fn parse_jwks_keys(doc: &Value) -> Result<Vec<JwkEntry>, ServerError> {
    let arr = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| ServerError::InvalidOidcToken("JWKS document missing keys array".into()))?;
    let mut out = Vec::new();
    for item in arr {
        if let Some(entry) = parse_single_jwk(item) {
            out.push(entry);
        }
    }
    Ok(out)
}

fn parse_single_jwk(item: &Value) -> Option<JwkEntry> {
    if let Some(use_val) = item.get("use")
        && use_val.as_str() != Some("sig")
    {
        return None;
    }
    let kty = item.get("kty")?.as_str()?;
    let kid = match item.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    let alg = match item.get("alg") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    let material = match kty {
        "RSA" => {
            let n = B64URL.decode(item.get("n")?.as_str()?.as_bytes()).ok()?;
            let e = B64URL.decode(item.get("e")?.as_str()?.as_bytes()).ok()?;
            JwkMaterial::Rsa { n, e }
        }
        "EC" => {
            if item.get("crv").and_then(Value::as_str) != Some("P-256") {
                return None;
            }
            let x = B64URL.decode(item.get("x")?.as_str()?.as_bytes()).ok()?;
            let y = B64URL.decode(item.get("y")?.as_str()?.as_bytes()).ok()?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            JwkMaterial::P256 {
                point_uncompressed: point,
            }
        }
        "OKP" => {
            if item.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                return None;
            }
            let x = B64URL.decode(item.get("x")?.as_str()?.as_bytes()).ok()?;
            let pubkey: [u8; 32] = x.try_into().ok()?;
            JwkMaterial::Ed25519 { pubkey }
        }
        _ => return None,
    };
    Some(JwkEntry { kid, alg, material })
}

fn verify_against_keys(
    keys: &[JwkEntry],
    alg: JwtAlg,
    kid: Option<&str>,
    signing_input: &[u8],
    signature: &[u8],
) -> bool {
    keys.iter().any(|entry| {
        if let Some(want_kid) = kid
            && entry.kid.as_deref() != Some(want_kid)
        {
            return false;
        }
        if entry.alg.as_deref().is_some_and(|a| a != alg.as_str()) {
            return false;
        }
        match (alg, &entry.material) {
            (JwtAlg::Rs256, JwkMaterial::Rsa { n, e }) => {
                let Ok(der) = encode_rsa_pkcs1_public_der(n, e) else {
                    return false;
                };
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der)
                    .verify(signing_input, signature)
                    .is_ok()
            }
            (JwtAlg::Es256, JwkMaterial::P256 { point_uncompressed }) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point_uncompressed)
                    .verify(signing_input, signature)
                    .is_ok()
            }
            (JwtAlg::EdDsa, JwkMaterial::Ed25519 { pubkey }) => {
                let Ok(sig): Result<[u8; 64], _> = signature.to_vec().try_into() else {
                    return false;
                };
                verify_ed25519(pubkey, signing_input, &sig).is_ok()
            }
            _ => false,
        }
    })
}

fn encode_rsa_pkcs1_public_der(n: &[u8], e: &[u8]) -> Result<Vec<u8>, ServerError> {
    if n.is_empty() || e.is_empty() {
        return Err(ServerError::InvalidOidcToken(
            "empty RSA JWK component".into(),
        ));
    }
    let mut seq_body = Vec::new();
    push_der_positive_integer(&mut seq_body, n);
    push_der_positive_integer(&mut seq_body, e);
    let mut out = Vec::with_capacity(seq_body.len() + 6);
    out.push(0x30);
    push_der_len(&mut out, seq_body.len());
    out.extend_from_slice(&seq_body);
    Ok(out)
}

fn push_der_positive_integer(out: &mut Vec<u8>, raw: &[u8]) {
    let trimmed = raw
        .iter()
        .position(|&b| b != 0)
        .map_or(&raw[..1], |i| &raw[i..]);
    let pad = usize::from(trimmed[0] >= 0x80);
    out.push(0x02);
    push_der_len(out, trimmed.len() + pad);
    if pad == 1 {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let slice = &bytes[first..];
        out.push(0x80 | u8::try_from(slice.len()).unwrap_or(0));
        out.extend_from_slice(slice);
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::{B64URL, JwtAlg, parse_cache_ttl_ms, parse_jwks_keys, verify_against_keys};
    use serde_json::json;

    #[test]
    fn rs256_jwk_verifies_valid_sig_and_rejects_mismatches() {
        let msg = b"eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS0xIn0.eyJzdWIiOiJ3b3JrZXI6dGVzdCJ9";
        let n_b64 = "t-p_Hdex_1H0jG1LsahMoJQhIYfRGat6QfM44PI1o5ofCFuCYe5L3zTJ_PKFFYr0V_cXxfBKL5-Qq4QzAkBazH6x40gIbv23JJk1PbISn3pX8NUaDkT1lV6R33j8Omib2QrkewuAI60YGMfXzHaB8G7MJCSGUWNgEQbqjwHLNE4axsH7dv5LtrMMMa4NP5D3EfHvSPMYbDEEJqG-sm1UhLo9AAdh56L6pHuG3ZbeqzZhTp2zKwUroTMO61yuYkIBU0RKImz09qtoZCFtZs8WW3x7VDtsIlvYyjGj-RSk32vwyMQ4UOIMFwMayR_wRBn1I3sq9CG4I4DrBXtyQzVz7Q";
        let sig_b64 = "SrmDGdRZGWaF_IDD26BDE5_UaAtp5Z86vY40H96bqAzmdj6KkcpHMFW_AC0s0PJ_moO40Te5567I0hCQXYgtpN0hALuLMqKYDy_dU-p3Xa_azLvw27kz3u4wXuTB_cK1yWpNawtVHyxaJcoep3AoHA61B7gXYALbqD4p8zkZbpnJ-EUFbxyeLuyemFPWENXBBGQuhwF5PKd76QdO42x9UL08ea4l9bUyV6_Q4DaP57UZHz4sSTukRIGT3XIitEAhV9zNYeBlpP0uN6mAS0BB9CJ7YrIwj4CNyeuYfybIdlIc8s0Pjxyzg1AGn4-qmGJv7rmbd75MsEJDdraj9oNYfA";
        let sig = B64URL.decode(sig_b64).unwrap();
        let jwks = parse_jwks_keys(&json!({
            "keys": [{ "kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256", "n": n_b64, "e": "AQAB" }]
        })).unwrap();

        assert!(verify_against_keys(
            &jwks,
            JwtAlg::Rs256,
            Some("rsa-1"),
            msg,
            &sig
        ));
        assert!(!verify_against_keys(
            &jwks,
            JwtAlg::Rs256,
            Some("other"),
            msg,
            &sig
        ));
        let mut flipped = sig.clone();
        flipped[0] ^= 0x01;
        assert!(!verify_against_keys(
            &jwks,
            JwtAlg::Rs256,
            Some("rsa-1"),
            msg,
            &flipped
        ));
        assert!(!verify_against_keys(
            &jwks,
            JwtAlg::Rs256,
            Some("rsa-1"),
            b"tampered.msg",
            &sig
        ));

        let wrong_use = parse_jwks_keys(&json!({
            "keys": [{ "kty": "RSA", "kid": "rsa-1", "use": "enc", "n": n_b64, "e": "AQAB" }]
        }))
        .unwrap();
        assert!(wrong_use.is_empty());

        let wrong_alg = parse_jwks_keys(&json!({
            "keys": [{ "kty": "RSA", "kid": "rsa-1", "alg": "ES256", "n": n_b64, "e": "AQAB" }]
        }))
        .unwrap();
        assert!(!verify_against_keys(
            &wrong_alg,
            JwtAlg::Rs256,
            Some("rsa-1"),
            msg,
            &sig
        ));
    }

    #[test]
    fn parse_cache_ttl_ms_clamps_bounds() {
        assert_eq!(parse_cache_ttl_ms(None), 300_000);
        assert_eq!(parse_cache_ttl_ms(Some("public, max-age=10")), 60_000);
        assert_eq!(parse_cache_ttl_ms(Some("max-age=99999")), 3_600_000);
        assert_eq!(parse_cache_ttl_ms(Some("max-age=600")), 600_000);
    }
}
