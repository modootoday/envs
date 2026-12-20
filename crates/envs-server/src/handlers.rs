//! Route dispatch and HTTP handlers for Hub v2 core API endpoints.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use envs_core::op::Role;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::fingerprint as compute_fingerprint;
use envs_crypto::kdf::sha256;
use envs_crypto::v5::entry_hash;

use crate::auth::{
    VerifyRequest, has_valid_internal_secret, parse_and_check_headers, record_verified_nonce,
    verify_signature_only,
};
use crate::config::ServerConfig;
use crate::control::{append_audit, list_oidc_bindings};
use crate::error::{ServerError, now_utc_ms};
use crate::nonce::{MIN_NONCE_TTL_MS, NonceStore};
use crate::oidc::{OidcVerifier, VerifiedOidcCaller};
use crate::outbound::{OutboundHttp, SsrfSafeHttpsClient};
use crate::protocol::{
    canonicalize_query, decode_lower_hex_fixed, parse_timestamp_rfc3339_ms,
    validate_normalized_path,
};
use crate::receipt::{HealthKeyInfo, HubKeyring, SignedReceipt};
use crate::storage::{
    CatalogHandle, CatalogPool, ControlDb, EntitlementLease, IncomingBlob, IncomingEntry,
    check_member_role, hydrate_state_pair, is_blob_in_set_scope, snapshot_state_pair,
    validate_and_commit_batch,
};
use crate::webhooks::WebhookDispatcher;

const DEFAULT_ENTRIES_LIMIT: usize = 100;
const MAX_ENTRIES_LIMIT: usize = 500;

/// Minimal HTTP request value passed into `HubApp::handle`.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Minimal HTTP response value emitted by `HubApp::handle`.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

/// Shared application state for the Hub v2 core HTTP server.
#[derive(Debug, Clone)]
pub struct HubApp {
    pub(crate) inner: Arc<HubInner>,
}

#[derive(Debug)]
pub(crate) struct HubInner {
    pub(crate) config: ServerConfig,
    pub(crate) keyring: HubKeyring,
    pub(crate) control_db: Arc<ControlDb>,
    pub(crate) catalog_pool: CatalogPool,
    pub(crate) nonce_store: NonceStore,
    pub(crate) oidc: OidcVerifier,
    pub(crate) webhooks: WebhookDispatcher,
}

impl HubApp {
    /// Initializes storage, keyring, fail-closed durable nonce cache, OIDC verifier, and webhook
    /// dispatcher from `config`.
    ///
    /// # Errors
    /// Returns `ServerError` if TLS, SQLite, worker thread, or key initialization fails.
    pub fn open(config: ServerConfig) -> Result<Self, ServerError> {
        let client: Arc<dyn OutboundHttp> = Arc::new(SsrfSafeHttpsClient::new()?);
        Self::open_with_outbound(config, &client, Duration::from_millis(500))
    }

    /// Initializes `HubApp` with a custom [`OutboundHttp`] transport and webhook retry delay.
    ///
    /// # Errors
    /// Returns `ServerError` if SQLite, worker thread, or key initialization fails.
    pub fn open_with_outbound(
        config: ServerConfig,
        outbound: &Arc<dyn OutboundHttp>,
        retry_base_delay: Duration,
    ) -> Result<Self, ServerError> {
        let keyring = HubKeyring::from_config(&config)?;
        let control_db = Arc::new(ControlDb::open(&config.data_root)?);
        let catalog_pool = CatalogPool::new(&config.data_root);
        let nonce_store = NonceStore::new(config.nonce_cache_capacity, MIN_NONCE_TTL_MS);
        nonce_store.load_durable(&control_db, now_utc_ms()?)?;
        let oidc = OidcVerifier::new(Arc::clone(outbound));
        let webhooks = WebhookDispatcher::start(
            Arc::clone(&control_db),
            &config.hub_ed25519_seed,
            outbound,
            retry_base_delay,
        )?;
        Ok(Self {
            inner: Arc::new(HubInner {
                config,
                keyring,
                control_db,
                catalog_pool,
                nonce_store,
                oidc,
                webhooks,
            }),
        })
    }

    #[must_use]
    pub fn webhook_dropped_count(&self) -> u64 {
        self.inner.webhooks.dropped_count()
    }

    #[must_use]
    pub fn config(&self) -> &ServerConfig {
        &self.inner.config
    }

    #[must_use]
    pub fn keyring(&self) -> &HubKeyring {
        &self.inner.keyring
    }

    /// Dispatches one HTTP request and translates any error into the canonical JSON error envelope.
    #[must_use]
    pub fn handle(&self, req: &HttpRequest) -> HttpResponse {
        match self.dispatch(req) {
            Ok(resp) => resp,
            Err(err) => error_response(&err),
        }
    }

    fn dispatch(&self, req: &HttpRequest) -> Result<HttpResponse, ServerError> {
        if req.body.len() > self.inner.config.max_request_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        let path = validate_normalized_path(&req.path)?;
        let _ = canonicalize_query(&req.query)?;

        match (req.method.as_str(), path) {
            ("GET", "/v2/health") => self.handle_health(),
            ("POST", "/v2/catalogs") => self.handle_create_catalog(req),
            ("POST", "/v2/entitlements/refresh") => self.handle_refresh_entitlement(req),
            ("GET", sub) if sub.starts_with("/v2/internal/state/") => {
                let catalog_id = sub.strip_prefix("/v2/internal/state/").unwrap_or("");
                if catalog_id.is_empty() || catalog_id.contains('/') {
                    return Err(ServerError::NotFound);
                }
                self.handle_get_internal_state(req, catalog_id)
            }
            ("POST", sub) if sub.starts_with("/v2/internal/state/") => {
                let catalog_id = sub.strip_prefix("/v2/internal/state/").unwrap_or("");
                if catalog_id.is_empty() || catalog_id.contains('/') {
                    return Err(ServerError::NotFound);
                }
                self.handle_post_internal_state(req, catalog_id)
            }
            _ => self.dispatch_catalog_route(req, path),
        }
    }

    fn dispatch_catalog_route(
        &self,
        req: &HttpRequest,
        path: &str,
    ) -> Result<HttpResponse, ServerError> {
        let Some(rest) = path.strip_prefix("/v2/catalogs/") else {
            return Err(ServerError::NotFound);
        };
        let (catalog_id, tail) = rest.split_once('/').ok_or(ServerError::NotFound)?;
        match (req.method.as_str(), tail) {
            ("GET", "head") => self.handle_get_head(req, catalog_id),
            ("GET", "entries") => self.handle_get_entries(req, catalog_id),
            ("POST", "entries") => self.handle_post_entries(req, catalog_id),
            ("GET", sub) if sub.starts_with("blobs/") => {
                let hash_hex = sub.strip_prefix("blobs/").unwrap_or("");
                if hash_hex.contains('/') || hash_hex.is_empty() {
                    return Err(ServerError::NotFound);
                }
                self.handle_get_blob(req, catalog_id, hash_hex)
            }
            ("GET", "metadata") => self.handle_get_metadata(req, catalog_id),
            ("PUT", sub) if sub.starts_with("schedules/") => {
                let set_id = sub.strip_prefix("schedules/").unwrap_or("");
                if set_id.contains('/') || set_id.is_empty() {
                    return Err(ServerError::NotFound);
                }
                self.handle_put_schedule(req, catalog_id, set_id)
            }
            ("GET", "audit") => self.handle_get_audit(req, catalog_id),
            ("GET", "oidc-bindings") => self.handle_get_oidc_bindings(req, catalog_id),
            ("POST", "oidc-bindings") => self.handle_post_oidc_binding(req, catalog_id),
            ("DELETE", sub) if sub.starts_with("oidc-bindings/") => {
                let binding_id = sub.strip_prefix("oidc-bindings/").unwrap_or("");
                if binding_id.contains('/') || binding_id.is_empty() {
                    return Err(ServerError::NotFound);
                }
                self.handle_delete_oidc_binding(req, catalog_id, binding_id)
            }
            ("GET", "webhooks") => self.handle_get_webhooks(req, catalog_id),
            ("POST", "webhooks") => self.handle_post_webhook(req, catalog_id),
            ("DELETE", sub) if sub.starts_with("webhooks/") => {
                let webhook_id = sub.strip_prefix("webhooks/").unwrap_or("");
                if webhook_id.contains('/') || webhook_id.is_empty() {
                    return Err(ServerError::NotFound);
                }
                self.handle_delete_webhook(req, catalog_id, webhook_id)
            }
            _ => Err(ServerError::NotFound),
        }
    }

    fn handle_health(&self) -> Result<HttpResponse, ServerError> {
        let payload = HealthResp {
            hub_id: self.inner.keyring.hub_id.clone(),
            hub_origin: self.inner.keyring.hub_origin.clone(),
            protocol_version: 2,
            status: "ok",
            hub_keys: self.inner.keyring.health_keys(),
        };
        json_response(200, &payload)
    }

    fn handle_create_catalog(&self, req: &HttpRequest) -> Result<HttpResponse, ServerError> {
        let now_ms = now_utc_ms()?;
        let auth = parse_and_check_headers(&req.headers, &self.inner.config, now_ms)?;
        let body: CreateCatalogReq = parse_json_body(&req.body)?;
        let incoming = IncomingEntry {
            entry_b64: body.entry_b64,
            signature: body.signature,
        };
        let (_uuid, row, parsed, ed25519_pub, _) =
            CatalogPool::decode_genesis_entry(&body.catalog_id, &incoming)?;
        let envs_core::op::Op::Genesis { x25519, .. } = &parsed.ops[0] else {
            return Err(ServerError::BadRequest {
                code: "invalid_genesis",
                message: "genesis entry must start with Op::Genesis".into(),
            });
        };
        let expected_fp = compute_fingerprint(x25519, &ed25519_pub);
        if parsed.signer != auth.signer || expected_fp != auth.signer {
            return Err(ServerError::Forbidden {
                code: "forbidden",
                message: "X-Envs-Signer does not match genesis owner identity".into(),
            });
        }
        let body_sha = sha256(&req.body);
        verify_signature_only(
            auth,
            &VerifyRequest {
                ed25519_public: &ed25519_pub,
                method: &req.method,
                path: &req.path,
                query: &req.query,
                body_sha256: &body_sha,
                catalog_id: None,
                now_ms,
                durable_nonce: true,
            },
        )?;

        let lease = self.resolve_create_lease(&req.headers, auth.signer, now_ms)?;
        record_verified_nonce(
            &self.inner.control_db,
            &self.inner.nonce_store,
            auth,
            now_ms,
            true,
        )?;

        let outcome = self.inner.catalog_pool.create_catalog(
            &self.inner.control_db,
            &body.catalog_id,
            &row,
            lease.as_ref(),
        )?;
        let status = if outcome.created { 201 } else { 200 };
        let _ = append_audit(
            &self.inner.control_db,
            &outcome.catalog_id,
            "identity",
            auth.signer,
            "catalog.create",
            None,
            status,
            now_ms,
        );
        let receipt = self.inner.keyring.sign_now(
            &outcome.catalog_id,
            &outcome.genesis_hash,
            outcome.head_seq,
            &outcome.head_hash,
        )?;
        let resp = CreateCatalogResp {
            catalog_id: outcome.catalog_id,
            genesis_hash: hex_lower(&outcome.genesis_hash),
            head_seq: outcome.head_seq,
            head_hash: hex_lower(&outcome.head_hash),
            receipt,
        };
        json_response(status, &resp)
    }

    fn resolve_create_lease(
        &self,
        headers: &BTreeMap<String, String>,
        signer: &str,
        now_ms: i64,
    ) -> Result<Option<EntitlementLease>, ServerError> {
        let internal_ok =
            has_valid_internal_secret(self.inner.config.internal_refresh_secret.as_ref(), headers);
        let allowlisted = self.inner.config.allowed_genesis_signers.contains(signer);
        if !internal_ok && !allowlisted {
            return Err(ServerError::Forbidden {
                code: "forbidden",
                message: "signer is not permitted to create catalogs on this hub".into(),
            });
        }
        if !internal_ok {
            return Ok(None);
        }
        let lease = parse_internal_lease_headers(headers)?;
        let expired = match &lease.entitled_until {
            Some(ts) => now_ms > parse_timestamp_rfc3339_ms(ts)?,
            None => false,
        };
        if lease.sync_paused || expired {
            return Err(ServerError::PaymentRequired {
                message: "active subscription required to create hosted catalog".into(),
            });
        }
        Ok(Some(lease))
    }

    fn handle_refresh_entitlement(&self, req: &HttpRequest) -> Result<HttpResponse, ServerError> {
        if !has_valid_internal_secret(
            self.inner.config.internal_refresh_secret.as_ref(),
            &req.headers,
        ) {
            return Err(ServerError::Unauthorized {
                code: "unauthorized",
                message: "valid internal secret required".into(),
            });
        }
        let now_ms = now_utc_ms()?;
        let auth = parse_and_check_headers(&req.headers, &self.inner.config, now_ms)?;
        let body: RefreshEntitlementReq = parse_json_body(&req.body)?;
        let arc = self.inner.catalog_pool.get_or_load(&body.catalog_id)?;
        let loaded = arc.lock()?;
        let (pubkey, role) = check_member_role(&loaded.state, auth.signer, false)?;
        let body_sha = sha256(&req.body);
        verify_signature_only(
            auth,
            &VerifyRequest {
                ed25519_public: &pubkey,
                method: &req.method,
                path: &req.path,
                query: &req.query,
                body_sha256: &body_sha,
                catalog_id: None,
                now_ms,
                durable_nonce: true,
            },
        )?;
        if role != Role::Owner {
            return Err(ServerError::Forbidden {
                code: "role_required",
                message: "catalog owner role required to refresh entitlement".into(),
            });
        }
        record_verified_nonce(
            &self.inner.control_db,
            &self.inner.nonce_store,
            auth,
            now_ms,
            true,
        )?;
        drop(loaded);

        let has_lease_headers = req.headers.contains_key("x-envs-entitlement-until")
            || req.headers.contains_key("x-envs-team-sharing")
            || req.headers.contains_key("x-envs-sync-paused");
        let lease = if has_lease_headers {
            parse_internal_lease_headers(&req.headers)?
        } else {
            if let Some(ts) = &body.entitled_until {
                let _ = parse_timestamp_rfc3339_ms(ts)?;
            }
            EntitlementLease {
                entitled_until: body.entitled_until.clone(),
                team_sharing: body.team_sharing,
                sync_paused: body.sync_paused,
            }
        };
        self.inner
            .control_db
            .update_entitlement(&body.catalog_id, &lease)?;
        let _ = append_audit(
            &self.inner.control_db,
            &body.catalog_id,
            "identity",
            auth.signer,
            "entitlement.refresh",
            None,
            200,
            now_ms,
        );
        if lease.sync_paused {
            let ev_data = serde_json::json!({
                "sync_paused": true,
                "entitled_until": lease.entitled_until,
            });
            self.inner
                .webhooks
                .enqueue_event(&body.catalog_id, "entitlement.paused", &ev_data);
        }
        json_response(
            200,
            &RefreshEntitlementResp {
                ok: true,
                catalog_id: body.catalog_id,
                sync_paused: lease.sync_paused,
            },
        )
    }

    fn authenticate_catalog_member<'a>(
        &self,
        req: &'a HttpRequest,
        catalog_id: &str,
        require_writer: bool,
    ) -> Result<VerifiedMember<'a>, ServerError> {
        if req.headers.contains_key("authorization") {
            return Err(ServerError::Unauthorized {
                code: "unauthorized",
                message: "OIDC tokens are not permitted on write endpoints".into(),
            });
        }
        let now_ms = now_utc_ms()?;
        let auth = parse_and_check_headers(&req.headers, &self.inner.config, now_ms)?;
        let arc = self.inner.catalog_pool.get_or_load(catalog_id)?;
        let loaded = arc.lock()?;
        let (pubkey, role) = check_member_role(&loaded.state, auth.signer, false)?;
        let body_sha = sha256(&req.body);
        verify_signature_only(
            auth,
            &VerifyRequest {
                ed25519_public: &pubkey,
                method: &req.method,
                path: &req.path,
                query: &req.query,
                body_sha256: &body_sha,
                catalog_id: Some(catalog_id),
                now_ms,
                durable_nonce: false,
            },
        )?;
        if require_writer && !matches!(role, Role::Owner | Role::Writer) {
            return Err(ServerError::Forbidden {
                code: "role_required",
                message: "writer or owner role required".into(),
            });
        }
        record_verified_nonce(
            &self.inner.control_db,
            &self.inner.nonce_store,
            auth,
            now_ms,
            false,
        )?;
        drop(loaded);
        Ok(VerifiedMember {
            arc,
            signer: auth.signer,
            now_ms,
        })
    }

    fn authorize_data_read<'a>(
        &self,
        req: &'a HttpRequest,
        catalog_id: &str,
    ) -> Result<ReadCaller<'a>, ServerError> {
        let has_authz = req.headers.contains_key("authorization");
        let has_envs_sig = req.headers.contains_key("x-envs-signature")
            || req.headers.contains_key("x-envs-signer")
            || req.headers.contains_key("x-envs-nonce")
            || req.headers.contains_key("x-envs-timestamp");
        if has_authz && has_envs_sig {
            return Err(ServerError::BadRequest {
                code: "invalid_request",
                message: "cannot combine OIDC bearer auth with request signature headers".into(),
            });
        }
        if let Some(auth_val) = req.headers.get("authorization") {
            let bearer = parse_bearer_token(auth_val)?;
            let now_ms = now_utc_ms()?;
            let arc = self.inner.catalog_pool.get_or_load(catalog_id)?;
            self.inner
                .control_db
                .ensure_writes_allowed(catalog_id, now_ms)?;
            let bindings = list_oidc_bindings(&self.inner.control_db, catalog_id)?;
            let caller = self.inner.oidc.verify_token(
                bearer,
                &self.inner.config.hub_origin,
                catalog_id,
                &bindings,
                now_ms,
            )?;
            return Ok(ReadCaller::Oidc {
                arc,
                caller,
                now_ms,
            });
        }
        let member = self.authenticate_catalog_member(req, catalog_id, false)?;
        Ok(ReadCaller::Identity {
            arc: member.arc,
            signer: member.signer,
        })
    }

    fn handle_get_head(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let caller = self.authorize_data_read(req, catalog_id)?;
        let (arc, oidc_audit) = match &caller {
            ReadCaller::Identity { arc, signer } => {
                let loaded = arc.lock()?;
                let _ = check_member_role(&loaded.state, signer, false)?;
                (Arc::clone(arc), None)
            }
            ReadCaller::Oidc {
                arc,
                caller,
                now_ms,
            } => (Arc::clone(arc), Some((caller.binding_id.clone(), *now_ms))),
        };
        let loaded = arc.lock()?;
        let head_seq = loaded.state.head_seq();
        let head_hash = loaded.state.head_hash();
        let genesis_hash = loaded.state.genesis_hash;
        drop(loaded);

        if let Some((binding_id, now_ms)) = oidc_audit {
            let _ = append_audit(
                &self.inner.control_db,
                catalog_id,
                "oidc",
                &binding_id,
                "oidc.read_head",
                None,
                200,
                now_ms,
            );
        }
        let receipt =
            self.inner
                .keyring
                .sign_now(catalog_id, &genesis_hash, head_seq, &head_hash)?;
        let resp = HeadResp {
            catalog_id: catalog_id.to_owned(),
            genesis_hash: hex_lower(&genesis_hash),
            head_seq,
            head_hash: hex_lower(&head_hash),
            receipt,
        };
        json_response(200, &resp)
    }

    fn handle_get_entries(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let (after_seq, limit) = parse_entries_query(&req.query)?;
        let caller = self.authorize_data_read(req, catalog_id)?;
        let (arc, oidc_audit) = match &caller {
            ReadCaller::Identity { arc, signer } => {
                let loaded = arc.lock()?;
                let _ = check_member_role(&loaded.state, signer, false)?;
                (Arc::clone(arc), None)
            }
            ReadCaller::Oidc {
                arc,
                caller,
                now_ms,
            } => (Arc::clone(arc), Some((caller.binding_id.clone(), *now_ms))),
        };
        let loaded = arc.lock()?;
        let rows = loaded
            .catalog
            .rows()
            .map_err(|e| ServerError::Internal(e.to_string()))?;
        let genesis_hash = loaded.state.genesis_hash;
        let head_seq = loaded.state.head_seq();
        let head_hash = loaded.state.head_hash();
        drop(loaded);

        if let Some((binding_id, now_ms)) = oidc_audit {
            let _ = append_audit(
                &self.inner.control_db,
                catalog_id,
                "oidc",
                &binding_id,
                "oidc.read_entries",
                None,
                200,
                now_ms,
            );
        }
        let entries: Vec<EntryItemResp> = rows
            .into_iter()
            .filter(|r| r.seq > after_seq)
            .take(limit)
            .map(|r| EntryItemResp {
                seq: r.seq,
                entry_hash: hex_lower(&entry_hash(&r.entry, &r.sig)),
                entry_b64: B64.encode(&r.entry),
                signature: hex_lower(&r.sig),
            })
            .collect();
        let receipt =
            self.inner
                .keyring
                .sign_now(catalog_id, &genesis_hash, head_seq, &head_hash)?;
        json_response(200, &GetEntriesResp { entries, receipt })
    }

    fn handle_post_entries(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let verified = self.authenticate_catalog_member(req, catalog_id, true)?;
        let body: AppendEntriesReq = parse_json_body(&req.body)?;
        let expect_hash: [u8; 32] = decode_lower_hex_fixed(&body.expected_head_hash)?;
        self.inner
            .control_db
            .ensure_writes_allowed(catalog_id, verified.now_ms)?;

        let mut loaded = verified.arc.lock()?;
        let _ = check_member_role(&loaded.state, verified.signer, true)?;
        let current_seq = loaded.state.head_seq();
        let current_hash = loaded.state.head_hash();
        let genesis_hash = loaded.state.genesis_hash;
        if current_seq != body.expected_head_seq || current_hash != expect_hash {
            drop(loaded);
            let receipt = self.inner.keyring.sign_now(
                catalog_id,
                &genesis_hash,
                current_seq,
                &current_hash,
            )?;
            return Err(ServerError::Conflict {
                code: "head_conflict",
                message: "expected_head_seq or expected_head_hash does not match catalog head"
                    .into(),
                receipt: Some(Box::new(receipt)),
            });
        }

        let entries: Vec<IncomingEntry> = body
            .entries
            .into_iter()
            .map(|e| IncomingEntry {
                entry_b64: e.entry_b64,
                signature: e.signature,
            })
            .collect();
        let blobs: Vec<IncomingBlob> = body
            .blobs
            .into_iter()
            .map(|b| IncomingBlob {
                sha256: b.sha256,
                bytes_b64: b.bytes_b64,
            })
            .collect();

        let appended_count = entries.len();
        let (new_seq, new_hash) = validate_and_commit_batch(
            &mut loaded,
            &entries,
            &blobs,
            self.inner.config.max_request_bytes,
        )?;
        drop(loaded);

        let _ = append_audit(
            &self.inner.control_db,
            catalog_id,
            "identity",
            verified.signer,
            "entries.append",
            None,
            200,
            verified.now_ms,
        );
        let head_hash_hex = hex_lower(&new_hash);
        let ev_data = serde_json::json!({
            "head_seq": new_seq,
            "head_hash": head_hash_hex,
            "appended": appended_count,
        });
        self.inner
            .webhooks
            .enqueue_event(catalog_id, "entry.appended", &ev_data);

        let receipt = self
            .inner
            .keyring
            .sign_now(catalog_id, &genesis_hash, new_seq, &new_hash)?;
        json_response(
            200,
            &AppendEntriesResp {
                head_seq: new_seq,
                head_hash: head_hash_hex,
                receipt,
            },
        )
    }

    fn handle_get_blob(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
        hash_hex: &str,
    ) -> Result<HttpResponse, ServerError> {
        let caller = self.authorize_data_read(req, catalog_id)?;
        let blob_hash: [u8; 32] = decode_lower_hex_fixed(hash_hex)?;
        let (arc, oidc_info) = match &caller {
            ReadCaller::Identity { arc, signer } => {
                let loaded = arc.lock()?;
                let _ = check_member_role(&loaded.state, signer, false)?;
                (Arc::clone(arc), None)
            }
            ReadCaller::Oidc {
                arc,
                caller,
                now_ms,
            } => (
                Arc::clone(arc),
                Some((
                    caller.binding_id.clone(),
                    caller.allowed_sets.clone(),
                    *now_ms,
                )),
            ),
        };
        let loaded = arc.lock()?;
        if let Some((binding_id, allowed_sets, now_ms)) = &oidc_info
            && !is_blob_in_set_scope(&loaded.state, &blob_hash, allowed_sets)
        {
            drop(loaded);
            let _ = append_audit(
                &self.inner.control_db,
                catalog_id,
                "oidc",
                binding_id,
                "oidc.read_blob",
                Some(hash_hex),
                404,
                *now_ms,
            );
            return Err(ServerError::NotFound);
        }
        let bytes = loaded
            .catalog
            .blob(&blob_hash)
            .map_err(|e| ServerError::Internal(e.to_string()))?;
        drop(loaded);

        let Some(bytes) = bytes else {
            if let Some((binding_id, _, now_ms)) = &oidc_info {
                let _ = append_audit(
                    &self.inner.control_db,
                    catalog_id,
                    "oidc",
                    binding_id,
                    "oidc.read_blob",
                    Some(hash_hex),
                    404,
                    *now_ms,
                );
            }
            return Err(ServerError::NotFound);
        };
        if let Some((binding_id, _, now_ms)) = &oidc_info {
            let _ = append_audit(
                &self.inner.control_db,
                catalog_id,
                "oidc",
                binding_id,
                "oidc.read_blob",
                Some(hash_hex),
                200,
                *now_ms,
            );
        }

        Ok(HttpResponse {
            status: 200,
            content_type: "application/octet-stream",
            extra_headers: vec![("ETag", format!("\"{hash_hex}\""))],
            body: bytes,
        })
    }

    fn handle_get_internal_state(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        if !has_valid_internal_secret(
            self.inner.config.internal_refresh_secret.as_ref(),
            &req.headers,
        ) {
            return Err(ServerError::Unauthorized {
                code: "unauthorized",
                message: "valid internal secret required".into(),
            });
        }
        let pair =
            snapshot_state_pair(&self.inner.catalog_pool, &self.inner.control_db, catalog_id)?;
        let (has_catalog, head_seq, head_hash, catalog_b64) = match pair.catalog {
            Some(snap) => (
                true,
                snap.head_seq,
                hex_lower(&snap.head_hash),
                Some(B64.encode(snap.bytes)),
            ),
            None => (false, 0, String::new(), None),
        };
        json_response(
            200,
            &InternalStateResp {
                catalog_id: catalog_id.to_owned(),
                has_catalog,
                head_seq,
                head_hash,
                catalog_b64,
                control_b64: B64.encode(pair.control_bytes),
            },
        )
    }

    fn handle_post_internal_state(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        if !has_valid_internal_secret(
            self.inner.config.internal_refresh_secret.as_ref(),
            &req.headers,
        ) {
            return Err(ServerError::Unauthorized {
                code: "unauthorized",
                message: "valid internal secret required".into(),
            });
        }
        let body: HydrateStateReq = parse_json_body(&req.body)?;
        let control_bytes = B64
            .decode(&body.control_b64)
            .map_err(|_| ServerError::BadRequest {
                code: "invalid_state",
                message: "invalid control_b64 base64".into(),
            })?;
        let cat_bytes = match body.catalog_b64.as_deref() {
            Some(b64) => Some(B64.decode(b64).map_err(|_| ServerError::BadRequest {
                code: "invalid_state",
                message: "invalid catalog_b64 base64".into(),
            })?),
            None => None,
        };
        let now_ms = now_utc_ms()?;
        let outcome = hydrate_state_pair(
            &self.inner.catalog_pool,
            &self.inner.control_db,
            &self.inner.nonce_store,
            catalog_id,
            &control_bytes,
            cat_bytes.as_deref(),
            now_ms,
        )?;
        let (has_catalog, head_seq, head_hash) = match outcome {
            Some((seq, hash)) => (true, seq, hex_lower(&hash)),
            None => (false, 0, String::new()),
        };
        json_response(
            200,
            &HydrateStateResp {
                ok: true,
                catalog_id: catalog_id.to_owned(),
                has_catalog,
                head_seq,
                head_hash,
            },
        )
    }
}

enum ReadCaller<'a> {
    Identity {
        arc: Arc<CatalogHandle>,
        signer: &'a str,
    },
    Oidc {
        arc: Arc<CatalogHandle>,
        caller: VerifiedOidcCaller,
        now_ms: i64,
    },
}

fn parse_bearer_token(header: &str) -> Result<&str, ServerError> {
    let trimmed = header.trim();
    if trimmed.len() <= 7
        || !trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
    {
        return Err(ServerError::InvalidOidcToken(
            "Authorization header must use Bearer scheme".into(),
        ));
    }
    let tok = trimmed[7..].trim();
    if tok.is_empty() {
        return Err(ServerError::InvalidOidcToken(
            "empty OIDC bearer token".into(),
        ));
    }
    Ok(tok)
}

struct VerifiedMember<'a> {
    arc: Arc<CatalogHandle>,
    signer: &'a str,
    now_ms: i64,
}

#[derive(Deserialize)]
struct CreateCatalogReq {
    catalog_id: String,
    entry_b64: String,
    signature: String,
}

#[derive(Serialize)]
struct CreateCatalogResp {
    catalog_id: String,
    genesis_hash: String,
    head_seq: u64,
    head_hash: String,
    receipt: SignedReceipt,
}

#[derive(Deserialize)]
struct RefreshEntitlementReq {
    catalog_id: String,
    #[serde(default)]
    entitled_until: Option<String>,
    #[serde(default)]
    team_sharing: bool,
    #[serde(default)]
    sync_paused: bool,
}

#[derive(Serialize)]
struct RefreshEntitlementResp {
    ok: bool,
    catalog_id: String,
    sync_paused: bool,
}

#[derive(Serialize)]
struct HealthResp {
    hub_id: String,
    hub_origin: String,
    protocol_version: u8,
    status: &'static str,
    hub_keys: Vec<HealthKeyInfo>,
}

#[derive(Serialize)]
struct HeadResp {
    catalog_id: String,
    genesis_hash: String,
    head_seq: u64,
    head_hash: String,
    receipt: SignedReceipt,
}

#[derive(Serialize)]
struct EntryItemResp {
    seq: u64,
    entry_hash: String,
    entry_b64: String,
    signature: String,
}

#[derive(Serialize)]
struct GetEntriesResp {
    entries: Vec<EntryItemResp>,
    receipt: SignedReceipt,
}

#[derive(Deserialize)]
struct EntryInput {
    entry_b64: String,
    signature: String,
}

#[derive(Deserialize)]
struct BlobInput {
    sha256: String,
    bytes_b64: String,
}

#[derive(Deserialize)]
struct AppendEntriesReq {
    expected_head_seq: u64,
    expected_head_hash: String,
    entries: Vec<EntryInput>,
    #[serde(default)]
    blobs: Vec<BlobInput>,
}

#[derive(Serialize)]
struct AppendEntriesResp {
    head_seq: u64,
    head_hash: String,
    receipt: SignedReceipt,
}

#[derive(Serialize)]
struct InternalStateResp {
    catalog_id: String,
    has_catalog: bool,
    head_seq: u64,
    head_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog_b64: Option<String>,
    control_b64: String,
}

#[derive(Deserialize)]
struct HydrateStateReq {
    #[serde(default)]
    catalog_b64: Option<String>,
    control_b64: String,
}

#[derive(Serialize)]
struct HydrateStateResp {
    ok: bool,
    catalog_id: String,
    has_catalog: bool,
    head_seq: u64,
    head_hash: String,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<&'a SignedReceipt>,
}

pub(crate) fn parse_json_body<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, ServerError> {
    serde_json::from_slice(bytes).map_err(|_| ServerError::BadRequest {
        code: "invalid_request",
        message: "malformed JSON request body".into(),
    })
}

fn parse_strict_bool_header(
    headers: &BTreeMap<String, String>,
    name: &str,
) -> Result<bool, ServerError> {
    let Some(raw) = headers.get(name) else {
        return Ok(false);
    };
    if raw == "1" || raw.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if raw == "0" || raw.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(ServerError::BadRequest {
            code: "invalid_request",
            message: format!("invalid boolean header {name}"),
        })
    }
}

fn parse_internal_lease_headers(
    headers: &BTreeMap<String, String>,
) -> Result<EntitlementLease, ServerError> {
    let entitled_until = match headers.get("x-envs-entitlement-until").map(String::as_str) {
        Some(v) if !v.is_empty() => {
            let _ = parse_timestamp_rfc3339_ms(v)?;
            Some(v.to_owned())
        }
        _ => None,
    };
    let team_sharing = parse_strict_bool_header(headers, "x-envs-team-sharing")?;
    let sync_paused = parse_strict_bool_header(headers, "x-envs-sync-paused")?;
    Ok(EntitlementLease {
        entitled_until,
        team_sharing,
        sync_paused,
    })
}

pub(crate) fn parse_entries_query(query: &str) -> Result<(u64, usize), ServerError> {
    let mut after_seq: Option<u64> = None;
    let mut limit: Option<usize> = None;
    if query.is_empty() {
        return Ok((0, DEFAULT_ENTRIES_LIMIT));
    }
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ServerError::BadRequest {
                code: "invalid_request",
                message: format!("invalid integer query parameter {k}"),
            });
        }
        match k {
            "after_seq" => {
                if after_seq.is_some() {
                    return Err(ServerError::BadRequest {
                        code: "invalid_request",
                        message: "duplicate after_seq query parameter".into(),
                    });
                }
                after_seq = Some(v.parse().map_err(|_| ServerError::BadRequest {
                    code: "invalid_request",
                    message: "after_seq must be an unsigned integer".into(),
                })?);
            }
            "limit" => {
                if limit.is_some() {
                    return Err(ServerError::BadRequest {
                        code: "invalid_request",
                        message: "duplicate limit query parameter".into(),
                    });
                }
                let requested: usize = v.parse().map_err(|_| ServerError::BadRequest {
                    code: "invalid_request",
                    message: "limit must be a positive integer".into(),
                })?;
                if requested == 0 {
                    return Err(ServerError::BadRequest {
                        code: "invalid_request",
                        message: "limit must be >= 1".into(),
                    });
                }
                limit = Some(requested.min(MAX_ENTRIES_LIMIT));
            }
            _ => {
                return Err(ServerError::BadRequest {
                    code: "invalid_request",
                    message: format!("unsupported query parameter {k}"),
                });
            }
        }
    }
    Ok((
        after_seq.unwrap_or(0),
        limit.unwrap_or(DEFAULT_ENTRIES_LIMIT),
    ))
}

pub(crate) fn json_response<T: Serialize>(
    status: u16,
    value: &T,
) -> Result<HttpResponse, ServerError> {
    let body = serde_json::to_vec(value)
        .map_err(|e| ServerError::Internal(format!("serialize JSON response: {e}")))?;
    Ok(HttpResponse {
        status,
        content_type: "application/json",
        extra_headers: Vec::new(),
        body,
    })
}

fn error_response(err: &ServerError) -> HttpResponse {
    let receipt = match err {
        ServerError::Conflict { receipt, .. } => receipt.as_deref(),
        _ => None,
    };
    let envelope = ErrorEnvelope {
        error: ErrorBody {
            code: err.error_code(),
            message: err.client_message(),
        },
        receipt,
    };
    let body = serde_json::to_vec(&envelope).unwrap_or_else(|_| {
        b"{\"error\":{\"code\":\"internal_error\",\"message\":\"internal server error\"}}".to_vec()
    });
    let mut extra_headers = Vec::new();
    if let ServerError::ServiceUnavailable {
        retry_after_secs: Some(secs),
        ..
    } = err
    {
        extra_headers.push(("Retry-After", secs.to_string()));
    }
    HttpResponse {
        status: err.status_code(),
        content_type: "application/json",
        extra_headers,
        body,
    }
}
