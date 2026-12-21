//! Workload Key Broker (`broker-v1`) HTTP client, GitHub Actions OIDC fetcher, and Mode 2 HPKE opener.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::{Value, json};
use url::{Url, form_urlencoded};
use zeroize::{Zeroize, Zeroizing};

use envs_crypto::ctx::ctx;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::hpke_wrap::{ephemeral_x25519_keypair, open_bytes};
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::random;
use envs_server::error::{format_utc_rfc3339_ms, now_utc_ms};
use envs_server::protocol::{parse_uuidv7_strict, validate_normalized_path};

use crate::args::{BearerTokenEnv, Env};
use crate::hub_client::{HttpReply, HubClient, parse_endpoint_for_origin, parse_hub_origin};

pub const DEFAULT_BROKER_ORIGIN: &str = "https://broker.envs.build";

/// Validated `broker-v1` client bound to one canonical broker origin.
#[derive(Debug, Clone)]
pub struct BrokerClient {
    origin: String,
    authority: String,
    http: HubClient,
}

#[derive(Debug, Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub required_audience: String,
    #[expect(dead_code)]
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
pub struct ExchangeResponse {
    pub catalog_id: String,
    pub policy_id: String,
    pub policy_version: u64,
    pub set_id: String,
    pub head_seq: u64,
    pub head_hash: String,
    #[expect(dead_code)]
    pub expires_at: String,
    pub capsule_b64: String,
}

#[derive(Debug, Deserialize)]
struct CapsulePayload {
    catalog_id: String,
    policy_id: String,
    policy_version: u64,
    set_id: String,
    head_seq: u64,
    head_hash: String,
    secrets: BTreeMap<String, String>,
}

/// Builds the domain-separated `broker-v1-req` signing input (`docs/protocol/broker-v1.md` §2.1).
///
/// # Errors
/// Returns an error string when `catalog_id` is invalid `UUIDv7` or `path` is not normalized.
#[allow(clippy::too_many_arguments)]
pub fn broker_request_signing_input(
    authority: &str,
    method: &str,
    path: &str,
    query: &str,
    body_sha256: &[u8; 32],
    timestamp: &str,
    nonce: &str,
    catalog_id: Option<&str>,
) -> Result<Vec<u8>, String> {
    let clean_path = validate_normalized_path(path).map_err(|e| e.to_string())?;
    let cat_bytes = match catalog_id {
        Some(id) => parse_uuidv7_strict(id).map_err(|e| e.to_string())?.to_vec(),
        None => Vec::new(),
    };
    Ok(ctx(
        "broker-v1-req",
        &[
            authority.as_bytes(),
            method.to_ascii_uppercase().as_bytes(),
            clean_path.as_bytes(),
            query.as_bytes(),
            body_sha256,
            timestamp.as_bytes(),
            nonce.as_bytes(),
            &cat_bytes,
        ],
    ))
}

/// Builds the HPKE context `info` for `broker-v1` Mode 2 capsules (`docs/protocol/broker-v1.md` §3.2).
///
/// # Errors
/// Returns an error string if any UUID field is not canonical lowercase `UUIDv7`.
pub fn broker_capsule_info(
    catalog_id: &str,
    policy_id: &str,
    policy_version: u64,
    challenge_id: &str,
    pk_job: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let cat_bytes = parse_uuidv7_strict(catalog_id).map_err(|e| e.to_string())?;
    let pol_bytes = parse_uuidv7_strict(policy_id).map_err(|e| e.to_string())?;
    let ch_bytes = parse_uuidv7_strict(challenge_id).map_err(|e| e.to_string())?;
    Ok(ctx(
        "broker-v1-capsule",
        &[
            &cat_bytes,
            &pol_bytes,
            &policy_version.to_be_bytes(),
            &ch_bytes,
            pk_job,
        ],
    ))
}

impl BrokerClient {
    /// Connects a `BrokerClient` to `raw_origin` (HTTPS required for non-loopback hosts).
    ///
    /// # Errors
    /// Returns a human-readable error if the origin URL is rejected.
    pub fn new(raw_origin: &str) -> Result<Self, String> {
        let parsed = parse_hub_origin(raw_origin)?;
        let http = HubClient::new(&parsed.canonical_origin)?;
        Ok(Self {
            origin: parsed.canonical_origin,
            authority: parsed.authority,
            http,
        })
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Sends an unauthenticated `GET` or `POST` JSON request to the broker.
    ///
    /// # Errors
    /// Returns an error string on HTTP transport/TLS failure.
    pub fn request_unauth(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<HttpReply, String> {
        let headers = if body.is_empty() {
            Vec::new()
        } else {
            vec![("Content-Type".into(), "application/json".into())]
        };
        self.http.request_raw(method, path, "", &headers, body)
    }

    /// Sends an owner Ed25519 `broker-v1-req` signed request.
    ///
    /// # Errors
    /// Returns an error string on clock, RNG, signing, or HTTP failure.
    pub fn request_signed(
        &self,
        identity: &Identity,
        method: &str,
        path: &str,
        query: &str,
        catalog_id: &str,
        body: &[u8],
    ) -> Result<HttpReply, String> {
        let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
        let ts = format_utc_rfc3339_ms(now_ms).map_err(|e| e.to_string())?;
        let nonce_raw: [u8; 16] = random::bytes().map_err(|e| format!("nonce rng: {e}"))?;
        let nonce = hex_lower(&nonce_raw);
        let bsha = sha256(body);
        let sign_in = broker_request_signing_input(
            &self.authority,
            method,
            path,
            query,
            &bsha,
            &ts,
            &nonce,
            Some(catalog_id),
        )?;
        let sig = hex_lower(&identity.sign(&sign_in));
        let headers = vec![
            ("X-Envs-Signer".into(), identity.fingerprint()),
            ("X-Envs-Timestamp".into(), ts),
            ("X-Envs-Nonce".into(), nonce),
            ("X-Envs-Signature".into(), sig),
            ("Content-Type".into(), "application/json".into()),
        ];
        self.http.request_raw(method, path, query, &headers, body)
    }
}

/// Resolves the broker origin from `--broker`, `ENVS_BROKER_ORIGIN`, or `https://broker.envs.build`.
#[must_use]
pub fn resolve_broker_origin(flag: Option<&str>, env: &Env) -> String {
    flag.filter(|s| !s.is_empty())
        .or_else(|| env.broker_origin.as_deref().filter(|s| !s.is_empty()))
        .unwrap_or(DEFAULT_BROKER_ORIGIN)
        .to_owned()
}

/// Requests a short-lived GitHub Actions OIDC JWT bound to `audience`.
///
/// # Errors
/// Returns an explicit error string if OIDC env vars are missing, malformed, or request fails.
pub fn fetch_github_oidc_token(env: &Env, audience: &str) -> Result<Zeroizing<String>, String> {
    let raw_url = env
        .actions_id_token_request_url
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or("ACTIONS_ID_TOKEN_REQUEST_URL is not set; enable `id-token: write` permission in GitHub Actions")?;
    let req_token = match &env.actions_id_token_request_token {
        BearerTokenEnv::Text(t) if !t.is_empty() => t,
        BearerTokenEnv::NotUnicode => {
            return Err("ACTIONS_ID_TOKEN_REQUEST_TOKEN is not valid UTF-8".into());
        }
        _ => {
            return Err(
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN is not set; enable `id-token: write` permission"
                    .into(),
            );
        }
    };

    let parsed_url =
        Url::parse(raw_url).map_err(|_| "malformed ACTIONS_ID_TOKEN_REQUEST_URL".to_owned())?;
    let host = parsed_url
        .host_str()
        .ok_or("ACTIONS_ID_TOKEN_REQUEST_URL missing host")?;
    let port_suffix = match parsed_url.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    let origin = parse_hub_origin(&format!("{}://{host}{port_suffix}", parsed_url.scheme()))?;
    let endpoint = parse_endpoint_for_origin(raw_url, &origin)?;
    let aud_param: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("audience", audience)
        .finish();
    let full_query = if endpoint.query.is_empty() {
        aud_param
    } else {
        format!("{}&{aud_param}", endpoint.query)
    };

    let client = HubClient::new(&origin.canonical_origin)?;
    let mut auth_header = format!("Bearer {}", req_token.as_str());
    let reply = client.request_raw(
        "GET",
        &endpoint.path,
        &full_query,
        &[("Authorization".into(), auth_header.clone())],
        &[],
    );
    auth_header.zeroize();
    let reply = reply?;
    if reply.status != 200 {
        let (code, message, _) = reply.parse_error();
        return Err(format!(
            "GitHub OIDC token request failed ({}, {code}): {message}",
            reply.status
        ));
    }
    let val: Value = serde_json::from_slice(&reply.body)
        .map_err(|_| "GitHub OIDC token response was not valid JSON".to_owned())?;
    let jwt = val
        .get("value")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("GitHub OIDC response missing `value` JWT")?;
    Ok(Zeroizing::new(jwt.to_owned()))
}

/// Runs the full 2-step `broker-v1` OIDC challenge-exchange flow and decrypts allowed secrets in RAM.
///
/// # Errors
/// Fails closed on any validation, challenge, OIDC, replay, policy, or HPKE authentication error.
#[allow(clippy::too_many_lines)]
pub fn resolve_oidc_secrets(
    env: &Env,
    broker_origin: &str,
    catalog_id: &str,
    policy_id: &str,
    set_name: &str,
    requested_keys: &[String],
) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let _ =
        parse_uuidv7_strict(catalog_id).map_err(|e| format!("invalid --catalog UUIDv7: {e}"))?;
    let _ = parse_uuidv7_strict(policy_id).map_err(|e| format!("invalid --policy UUIDv7: {e}"))?;

    let client = BrokerClient::new(broker_origin)?;
    let (sk_job, pk_job) =
        ephemeral_x25519_keypair().map_err(|e| format!("ephemeral keypair: {e}"))?;
    let pk_hex = hex_lower(&pk_job);

    let req_keys_opt: Option<&[String]> = (!requested_keys.is_empty()).then_some(requested_keys);
    let ch_body = serde_json::to_vec(&json!({
        "catalog_id": catalog_id,
        "policy_id": policy_id,
        "pk_job_x25519_hex": pk_hex,
        "set_name": set_name,
        "requested_keys": req_keys_opt,
    }))
    .map_err(|e| format!("serialize challenge: {e}"))?;
    let ch_reply = client.request_unauth("POST", "/v1/challenges", &ch_body)?;
    if ch_reply.status != 200 {
        let (code, msg, _) = ch_reply.parse_error();
        return Err(format!(
            "broker challenge failed ({}, {code}): {msg}",
            ch_reply.status
        ));
    }
    let ch: ChallengeResponse = serde_json::from_slice(&ch_reply.body)
        .map_err(|_| "malformed broker challenge JSON".to_owned())?;
    let _ = parse_uuidv7_strict(&ch.challenge_id)
        .map_err(|_| "broker returned non-UUIDv7 challenge_id".to_owned())?;

    let expected_aud = format!(
        "{}/v1/exchange/{catalog_id}/{}",
        client.origin().trim_end_matches('/'),
        ch.challenge_id
    );
    if ch.required_audience != expected_aud {
        return Err(format!(
            "broker returned unexpected audience `{}` (expected `{expected_aud}`)",
            ch.required_audience
        ));
    }

    let jwt = fetch_github_oidc_token(env, &ch.required_audience)?;
    let ex_body = Zeroizing::new(
        serde_json::to_vec(&json!({
            "catalog_id": catalog_id,
            "challenge_id": ch.challenge_id,
            "pk_job_x25519_hex": pk_hex,
            "oidc_jwt": jwt.as_str(),
            "requested_keys": req_keys_opt,
        }))
        .map_err(|e| format!("serialize exchange: {e}"))?,
    );
    drop(jwt);

    let ex_reply = client.request_unauth("POST", "/v1/exchange", &ex_body)?;
    drop(ex_body);
    if ex_reply.status != 200 {
        let (code, msg, _) = ex_reply.parse_error();
        return Err(format!(
            "broker exchange failed ({}, {code}): {msg}",
            ex_reply.status
        ));
    }
    let ex: ExchangeResponse = serde_json::from_slice(&ex_reply.body)
        .map_err(|_| "malformed broker exchange JSON".to_owned())?;
    if ex.catalog_id != catalog_id || ex.policy_id != policy_id {
        return Err("broker exchange metadata mismatch".into());
    }

    let capsule_bytes = B64
        .decode(ex.capsule_b64.trim())
        .map_err(|_| "malformed broker capsule base64".to_owned())?;
    let info = broker_capsule_info(
        catalog_id,
        policy_id,
        ex.policy_version,
        &ch.challenge_id,
        &pk_job,
    )?;
    let plain_bytes = open_bytes(&sk_job, &info, &capsule_bytes)
        .map_err(|_| "broker capsule authentication failed (HPKE open rejected)".to_owned())?;
    drop(sk_job);

    let payload: CapsulePayload = serde_json::from_slice(plain_bytes.as_slice())
        .map_err(|_| "malformed decrypted broker capsule JSON".to_owned())?;
    if payload.catalog_id != catalog_id
        || payload.policy_id != policy_id
        || payload.policy_version != ex.policy_version
        || payload.set_id != ex.set_id
        || payload.head_seq != ex.head_seq
        || payload.head_hash != ex.head_hash
    {
        return Err("decrypted capsule metadata mismatch against exchange header".into());
    }

    let allowed_set: Option<BTreeSet<&str>> =
        (!requested_keys.is_empty()).then(|| requested_keys.iter().map(String::as_str).collect());
    let mut out = Vec::with_capacity(payload.secrets.len());
    for (k, v) in payload.secrets {
        if let Some(ref want) = allowed_set
            && !want.contains(k.as_str())
        {
            return Err(format!(
                "broker returned unexpected secret `{}` outside requested `--key` filter",
                k.escape_debug()
            ));
        }
        out.push((k, Zeroizing::new(v)));
    }
    if let Some(ref want) = allowed_set {
        let got: BTreeSet<&str> = out.iter().map(|(k, _)| k.as_str()).collect();
        for missing in want {
            if !got.contains(missing) {
                return Err(format!(
                    "requested secret `{}` missing from broker capsule",
                    missing.escape_debug()
                ));
            }
        }
    }
    Ok(out)
}
