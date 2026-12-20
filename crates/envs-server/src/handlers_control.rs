//! Control-plane HTTP handlers (`/metadata`, `/schedules`, `/audit`, `/oidc-bindings`, `/webhooks`).

use serde::{Deserialize, Serialize};

use envs_core::op::Role;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::kdf::sha256;

use crate::auth::{
    VerifyRequest, parse_and_check_headers, record_verified_nonce, verify_signature_only,
};
use crate::control::{
    AuditEntryRec, ScheduleRec, WebhookPublicRec, append_audit, delete_oidc_binding,
    delete_webhook, insert_oidc_binding, insert_webhook, list_audit, list_oidc_bindings,
    list_schedules, list_webhooks_public, upsert_schedule, validate_webhook_events,
};
use crate::error::{ServerError, now_utc_ms};
use crate::handlers::{
    HttpRequest, HttpResponse, HubApp, json_response, parse_entries_query, parse_json_body,
};
use crate::oidc::{CreateOidcBindingInput, OidcBindingRec, validate_oidc_binding_input};
use crate::protocol::parse_uuidv7_strict;
use crate::storage::{CatalogControlRow, check_member_role};

#[derive(Serialize)]
struct MetadataEntitlement {
    #[serde(skip_serializing_if = "Option::is_none")]
    entitled_until: Option<String>,
    team_sharing: bool,
    sync_paused: bool,
}

#[derive(Serialize)]
struct MetadataResp {
    catalog_id: String,
    genesis_hash: String,
    head_seq: u64,
    head_hash: String,
    set_count: usize,
    member_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    entitlement: Option<MetadataEntitlement>,
    schedules: Vec<ScheduleRec>,
}

#[derive(Deserialize)]
struct PutScheduleReq {
    interval_days: u32,
    #[serde(default)]
    warn_days: u32,
}

#[derive(Serialize)]
struct AuditResp {
    entries: Vec<AuditEntryRec>,
}

#[derive(Serialize)]
struct OidcBindingsResp {
    bindings: Vec<OidcBindingRec>,
}

#[derive(Deserialize)]
struct CreateWebhookReq {
    url: String,
    events: Vec<String>,
}

#[derive(Serialize)]
struct WebhooksResp {
    webhooks: Vec<WebhookPublicRec>,
}

#[derive(Serialize)]
struct DeletedResp {
    deleted: bool,
    id: String,
}

struct VerifiedOwner<'a> {
    signer: &'a str,
    now_ms: i64,
}

impl HubApp {
    pub(crate) fn handle_get_metadata(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let verified = self.authenticate_control_role(req, catalog_id, false, false, false)?;
        let arc = self.inner.catalog_pool.get_or_load(catalog_id)?;
        let loaded = arc
            .lock()
            .map_err(|_| ServerError::Internal("catalog mutex poisoned".into()))?;
        let _ = check_member_role(&loaded.state, verified.signer, false)?;
        let genesis_hash = hex_lower(&loaded.state.genesis_hash);
        let head_seq = loaded.state.head_seq();
        let head_hash = hex_lower(&loaded.state.head_hash());
        let set_count = loaded.state.sets.len();
        let member_count = loaded
            .state
            .identities
            .values()
            .filter(|id| id.role.is_some())
            .count();
        drop(loaded);

        let schedules = list_schedules(&self.inner.control_db, catalog_id)?;
        let entitlement = self
            .inner
            .control_db
            .catalog_control(catalog_id)?
            .map(map_entitlement);

        json_response(
            200,
            &MetadataResp {
                catalog_id: catalog_id.to_owned(),
                genesis_hash,
                head_seq,
                head_hash,
                set_count,
                member_count,
                entitlement,
                schedules,
            },
        )
    }

    pub(crate) fn handle_put_schedule(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
        set_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let _ = parse_uuidv7_strict(set_id)?;
        let verified = self.authenticate_control_role(req, catalog_id, true, true, true)?;
        let body: PutScheduleReq = parse_json_body(&req.body)?;
        let rec = upsert_schedule(
            &self.inner.control_db,
            catalog_id,
            set_id,
            body.interval_days,
            body.warn_days,
            verified.now_ms,
        )?;
        let _ = append_audit(
            &self.inner.control_db,
            catalog_id,
            "identity",
            verified.signer,
            "schedule.put",
            Some(set_id),
            200,
            verified.now_ms,
        );
        json_response(200, &rec)
    }

    pub(crate) fn handle_get_audit(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let (after_seq, limit) = parse_entries_query(&req.query)?;
        let _verified = self.authenticate_control_role(req, catalog_id, true, false, false)?;
        let entries = list_audit(&self.inner.control_db, catalog_id, after_seq, limit)?;
        json_response(200, &AuditResp { entries })
    }

    pub(crate) fn handle_get_oidc_bindings(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let _verified = self.authenticate_control_role(req, catalog_id, true, false, false)?;
        let bindings = list_oidc_bindings(&self.inner.control_db, catalog_id)?;
        json_response(200, &OidcBindingsResp { bindings })
    }

    pub(crate) fn handle_post_oidc_binding(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let verified = self.authenticate_control_role(req, catalog_id, true, true, true)?;
        let body: CreateOidcBindingInput = parse_json_body(&req.body)?;
        let validated = validate_oidc_binding_input(&body, self.inner.oidc.outbound())?;
        let created = insert_oidc_binding(
            &self.inner.control_db,
            catalog_id,
            &validated,
            verified.signer,
            verified.now_ms,
        )?;
        let _ = append_audit(
            &self.inner.control_db,
            catalog_id,
            "identity",
            verified.signer,
            "oidc_binding.create",
            Some(&created.binding_id),
            201,
            verified.now_ms,
        );
        json_response(201, &created)
    }

    pub(crate) fn handle_delete_oidc_binding(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
        binding_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let _ = parse_uuidv7_strict(binding_id)?;
        let verified = self.authenticate_control_role(req, catalog_id, true, false, true)?;
        let removed = delete_oidc_binding(&self.inner.control_db, catalog_id, binding_id)?;
        if !removed {
            return Err(ServerError::NotFound);
        }
        let _ = append_audit(
            &self.inner.control_db,
            catalog_id,
            "identity",
            verified.signer,
            "oidc_binding.delete",
            Some(binding_id),
            200,
            verified.now_ms,
        );
        json_response(
            200,
            &DeletedResp {
                deleted: true,
                id: binding_id.to_owned(),
            },
        )
    }

    pub(crate) fn handle_get_webhooks(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let _verified = self.authenticate_control_role(req, catalog_id, true, false, false)?;
        let webhooks = list_webhooks_public(&self.inner.control_db, catalog_id)?;
        json_response(200, &WebhooksResp { webhooks })
    }

    pub(crate) fn handle_post_webhook(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let verified = self.authenticate_control_role(req, catalog_id, true, true, true)?;
        let body: CreateWebhookReq = parse_json_body(&req.body)?;
        let canonical_url = self
            .inner
            .oidc
            .outbound()
            .validate_registration_url(&body.url)?;
        let events = validate_webhook_events(&body.events)?;
        let created = insert_webhook(
            &self.inner.control_db,
            &self.inner.config.hub_ed25519_seed,
            catalog_id,
            &canonical_url,
            &events,
            verified.signer,
            verified.now_ms,
        )?;
        let _ = append_audit(
            &self.inner.control_db,
            catalog_id,
            "identity",
            verified.signer,
            "webhook.create",
            Some(&created.webhook_id),
            201,
            verified.now_ms,
        );
        json_response(201, &created)
    }

    pub(crate) fn handle_delete_webhook(
        &self,
        req: &HttpRequest,
        catalog_id: &str,
        webhook_id: &str,
    ) -> Result<HttpResponse, ServerError> {
        let _ = parse_uuidv7_strict(webhook_id)?;
        let verified = self.authenticate_control_role(req, catalog_id, true, false, true)?;
        let removed = delete_webhook(&self.inner.control_db, catalog_id, webhook_id)?;
        if !removed {
            return Err(ServerError::NotFound);
        }
        let _ = append_audit(
            &self.inner.control_db,
            catalog_id,
            "identity",
            verified.signer,
            "webhook.delete",
            Some(webhook_id),
            200,
            verified.now_ms,
        );
        json_response(
            200,
            &DeletedResp {
                deleted: true,
                id: webhook_id.to_owned(),
            },
        )
    }

    fn authenticate_control_role<'a>(
        &self,
        req: &'a HttpRequest,
        catalog_id: &str,
        require_owner: bool,
        reject_when_paused: bool,
        durable_nonce: bool,
    ) -> Result<VerifiedOwner<'a>, ServerError> {
        if req.headers.contains_key("authorization") {
            return Err(ServerError::Unauthorized {
                code: "unauthorized",
                message: "OIDC tokens are not permitted on control-plane endpoints".into(),
            });
        }
        let now_ms = now_utc_ms()?;
        let auth = parse_and_check_headers(&req.headers, &self.inner.config, now_ms)?;
        let arc = self.inner.catalog_pool.get_or_load(catalog_id)?;
        let loaded = arc
            .lock()
            .map_err(|_| ServerError::Internal("catalog mutex poisoned".into()))?;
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
                durable_nonce,
            },
        )?;
        if require_owner && role != Role::Owner {
            return Err(ServerError::Forbidden {
                code: "role_required",
                message: "catalog owner role required".into(),
            });
        }
        if reject_when_paused {
            self.inner
                .control_db
                .ensure_writes_allowed(catalog_id, now_ms)?;
        }
        record_verified_nonce(
            &self.inner.control_db,
            &self.inner.nonce_store,
            auth,
            now_ms,
            durable_nonce,
        )?;
        drop(loaded);
        Ok(VerifiedOwner {
            signer: auth.signer,
            now_ms,
        })
    }
}

fn map_entitlement(row: CatalogControlRow) -> MetadataEntitlement {
    MetadataEntitlement {
        entitled_until: row.entitled_until,
        team_sharing: row.team_sharing,
        sync_paused: row.sync_paused,
    }
}
