//! Hub v2 CLI sync and link commands: `link`, `push`, `pull`, `status`, plus control-plane
//! dispatch to `hub_admin`.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroize;

use envs_core::op::{Hash, Op, State, decode_entry};
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::Identity;
use envs_crypto::provider::IdentityKey;
use envs_server::error::now_utc_ms;
use envs_server::protocol::decode_lower_hex_fixed;
use envs_server::{HealthKeyInfo, SignedReceipt};
use envs_store::hub_trust::{HubPinRecord, PinnedHubKey};
use envs_store::{LogRow, Session, TrustStore, replay};

use crate::args::Env;
use crate::catalog::{
    CommonOpts, consume_common_flag, load_optional_profile, open_session, open_trust_store,
    report_store_error, resolve_catalog_path, unlock_resolved_identity,
};
use crate::hub_client::{
    HttpReply, HubClient, format_uuid, parse_hub_origin, verify_and_record_receipt,
    verify_receipt_in_memory,
};
use crate::{hub_admin, hub_auth};

const MAX_PULL_PAGES: usize = 10_000;

pub const USAGE: &str = "\
Usage: envs hub auth <login|status|logout> ...
       envs hub link <origin> [--register] [common]
       envs hub link --unlink [common]
       envs hub push [common]
       envs hub pull [common]
       envs hub status [common]
       envs hub refresh [common]
       envs hub schedule set <set|uuid> --interval <days> [--warn <days>] [common]
       envs hub oidc <list|add|rm> ...
       envs hub webhook <list|add|rm> ...
       envs hub audit [--after-seq <n>] [--limit <n>] [common]\n";

pub struct HubCtx {
    pub session: Session,
    pub trust: TrustStore,
    pub identity: IdentityKey,
    pub pin: HubPinRecord,
    pub client: HubClient,
    pub catalog_id: String,
}

impl HubCtx {
    pub fn signed(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> Result<HttpReply, String> {
        self.client.request_signed(
            self.identity.identity(),
            method,
            path,
            query,
            Some(&self.catalog_id),
            body,
            &[],
        )
    }

    pub fn verify_receipt(&mut self, receipt: &SignedReceipt) -> Result<(), String> {
        let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
        verify_and_record_receipt(
            &self.trust,
            &self.pin,
            receipt,
            self.session.state(),
            now_ms,
        )?;
        self.pin = self
            .trust
            .load_hub_pin(&self.pin.genesis_hash)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "pinned hub record missing after advance".to_owned())?;
        Ok(())
    }
}

pub fn run(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(sub) = args.next() else {
        let _ = writeln!(err, "envs: missing hub subcommand\n{USAGE}");
        return ExitCode::from(2);
    };
    match sub.as_str() {
        "auth" => hub_auth::run(args, env, input, out, err),
        "link" => run_link(args, env, input, out, err),
        "push" => run_push(args, env, input, out, err),
        "pull" => run_pull(args, env, input, out, err),
        "status" => run_status(args, env, input, out, err),
        "refresh" => run_refresh(args, env, input, out, err),
        "-h" | "--help" | "help" => {
            let _ = writeln!(out, "{USAGE}");
            ExitCode::SUCCESS
        }
        other => hub_admin::run(other, args, env, input, out, err),
    }
}

pub fn open_hub_ctx(
    common: &CommonOpts,
    env: &Env,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<HubCtx, ExitCode> {
    let profile = load_optional_profile(env, err)?;
    let cat_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let session = open_session(&cat_path, env, err)?;
    let trust = open_trust_store(env, err)?;
    let id_key = unlock_resolved_identity(common, env, &profile, input, err)?;
    let pin = match trust.load_hub_pin(&session.state().genesis_hash) {
        Ok(Some(p)) => p,
        Ok(None) => {
            let _ = writeln!(
                err,
                "envs: catalog is not linked to any hub; run `envs hub link` first"
            );
            return Err(ExitCode::FAILURE);
        }
        Err(e) => return Err(report_store_error(err, &e)),
    };
    let client = HubClient::new(&pin.hub_origin).map_err(|msg| {
        let _ = writeln!(err, "envs: {msg}");
        ExitCode::FAILURE
    })?;
    let catalog_id = format_uuid(&session.state().catalog_id);
    Ok(HubCtx {
        session,
        trust,
        identity: id_key,
        pin,
        client,
        catalog_id,
    })
}

pub fn report_http_err(reply: &HttpReply, err: &mut impl Write) -> ExitCode {
    let (code, message, _) = reply.parse_error();
    let _ = writeln!(err, "envs: hub error ({}, {code}): {message}", reply.status);
    ExitCode::FAILURE
}

pub fn parse_u32_flag(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<u32, String> {
    let raw = args
        .next()
        .ok_or_else(|| format!("{flag} needs a number"))?;
    raw.parse::<u32>()
        .map_err(|_| format!("{flag} must be a non-negative integer"))
}

pub fn parse_u64_flag(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<u64, String> {
    let raw = args
        .next()
        .ok_or_else(|| format!("{flag} needs a number"))?;
    raw.parse::<u64>()
        .map_err(|_| format!("{flag} must be a non-negative integer"))
}

fn parse_common_only(mut args: impl Iterator<Item = String>) -> Result<CommonOpts, String> {
    let mut common = CommonOpts::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut common)? {
            continue;
        }
        return Err(format!("unexpected argument {}", arg.escape_debug()));
    }
    Ok(common)
}

#[derive(Default)]
struct LinkArgs {
    common: CommonOpts,
    origin: Option<String>,
    register: bool,
    unlink: bool,
}

fn parse_link(mut args: impl Iterator<Item = String>) -> Result<LinkArgs, String> {
    let mut out = LinkArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--register" => out.register = true,
            "--unlink" => out.unlink = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if out.origin.is_none() => out.origin = Some(arg),
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if out.unlink && (out.register || out.origin.is_some()) {
        return Err("--unlink cannot be combined with <origin> or --register".into());
    }
    if !out.unlink && out.origin.is_none() {
        return Err("missing <origin> URL (use https://... or http://127.0.0.1:...)".into());
    }
    Ok(out)
}

#[derive(Deserialize)]
struct HealthPayload {
    hub_id: String,
    hub_origin: String,
    protocol_version: u8,
    hub_keys: Vec<HealthKeyInfo>,
}

#[derive(Deserialize)]
struct LinkHeadPayload {
    genesis_hash: String,
    receipt: SignedReceipt,
}

fn run_link(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_link(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(profile) = load_optional_profile(env, err) else {
        return ExitCode::FAILURE;
    };
    let cat_path = resolve_catalog_path(parsed.common.catalog.as_deref(), env, &profile);
    let Ok(session) = open_session(&cat_path, env, err) else {
        return ExitCode::FAILURE;
    };
    let Ok(trust) = open_trust_store(env, err) else {
        return ExitCode::FAILURE;
    };
    let genesis = session.state().genesis_hash;
    if parsed.unlink {
        return match trust.remove_hub_pin(&genesis) {
            Ok(true) => {
                let _ = writeln!(out, "hub link removed");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                let _ = writeln!(err, "envs: catalog is not linked to a hub");
                ExitCode::FAILURE
            }
            Err(e) => report_store_error(err, &e),
        };
    }
    let Some(raw_origin) = parsed.origin.as_deref() else {
        return ExitCode::from(2);
    };
    let Ok(id_key) = unlock_resolved_identity(&parsed.common, env, &profile, input, err) else {
        return ExitCode::FAILURE;
    };
    link_to_hub(
        env,
        &session,
        &trust,
        id_key.identity(),
        raw_origin,
        parsed.register,
        out,
        err,
    )
}

#[allow(clippy::too_many_arguments)]
fn link_to_hub(
    env: &Env,
    session: &Session,
    trust: &TrustStore,
    identity: &Identity,
    raw_origin: &str,
    register: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let origin = match parse_hub_origin(raw_origin) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let client = match HubClient::new(&origin.canonical_origin) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let mut pin = match fetch_pin_from_health(&client, session, &origin.canonical_origin) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let prev = match trust.load_hub_pin(&pin.genesis_hash) {
        Ok(p) => p,
        Err(e) => return report_store_error(err, &e),
    };
    if let Some(old) = &prev {
        if old.hub_id != pin.hub_id || old.hub_origin != pin.hub_origin {
            let _ = writeln!(
                err,
                "envs: catalog already linked to hub `{}` ({}); run `envs hub link --unlink` first",
                old.hub_id, old.hub_origin
            );
            return ExitCode::FAILURE;
        }
        pin.last_receipt = old.last_receipt;
    }
    let cat_id = format_uuid(&pin.catalog_id);
    let reply = if register {
        match register_catalog_request(
            env,
            &client,
            identity,
            session,
            &origin.canonical_origin,
            &cat_id,
        ) {
            Ok(r) => r,
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match client.request_signed(
            identity,
            "GET",
            &format!("/v2/catalogs/{cat_id}/head"),
            "",
            Some(&cat_id),
            &[],
            &[],
        ) {
            Ok(r) => r,
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::FAILURE;
            }
        }
    };
    if reply.status != 200 && reply.status != 201 {
        return report_http_err(&reply, err);
    }
    finish_link_verification(
        trust,
        session,
        &mut pin,
        prev.as_ref(),
        &reply.body,
        out,
        err,
    )
}

fn finish_link_verification(
    trust: &TrustStore,
    session: &Session,
    pin: &mut HubPinRecord,
    prev: Option<&HubPinRecord>,
    body: &[u8],
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Ok(head) = serde_json::from_slice::<LinkHeadPayload>(body) else {
        let _ = writeln!(err, "envs: malformed JSON response from hub");
        return ExitCode::FAILURE;
    };
    if head.genesis_hash != hex_lower(&session.state().genesis_hash) {
        let _ = writeln!(err, "envs: hub security error: genesis_hash mismatch");
        return ExitCode::FAILURE;
    }
    let Ok(now_ms) = now_utc_ms() else {
        let _ = writeln!(err, "envs: system clock error");
        return ExitCode::FAILURE;
    };
    if let Some(old) = prev
        && old.active_key != pin.active_key
        && let Err(msg) = verify_receipt_in_memory(old, &head.receipt, session.state(), now_ms)
    {
        let _ = writeln!(
            err,
            "envs: hub active key changed unverified ({msg}); run `envs hub link --unlink` first"
        );
        return ExitCode::FAILURE;
    }
    let verified_state = match verify_receipt_in_memory(pin, &head.receipt, session.state(), now_ms)
    {
        Ok(st) => st,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    pin.last_receipt = Some(verified_state);
    if let Err(e) = trust.save_hub_pin(pin) {
        return report_store_error(err, &e);
    }
    let _ = writeln!(
        out,
        "linked catalog {} to {} (hub_id={}, key={})",
        format_uuid(&pin.catalog_id),
        pin.hub_origin,
        pin.hub_id,
        pin.active_key.key_id
    );
    ExitCode::SUCCESS
}

fn fetch_pin_from_health(
    client: &HubClient,
    session: &Session,
    expected_origin: &str,
) -> Result<HubPinRecord, String> {
    let reply = client.request_public("GET", "/v2/health")?;
    if reply.status != 200 {
        let (code, message, _) = reply.parse_error();
        return Err(format!(
            "hub health failed ({}, {code}): {message}",
            reply.status
        ));
    }
    let health: HealthPayload =
        serde_json::from_slice(&reply.body).map_err(|_| "malformed /v2/health JSON".to_owned())?;
    if health.protocol_version != 2 {
        return Err(format!(
            "unsupported hub protocol version {}",
            health.protocol_version
        ));
    }
    if health.hub_origin != expected_origin {
        return Err(format!(
            "hub_origin mismatch: server advertises {}, expected {expected_origin}",
            health.hub_origin
        ));
    }
    let mut keys = health.hub_keys;
    keys.sort_by_key(|k| k.not_after.is_some());
    let mut iter = keys
        .into_iter()
        .map(decode_pinned_key)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter();
    let active_key = iter.next().ok_or("hub health advertised zero keys")?;
    let overlap_key = iter.next();
    Ok(HubPinRecord {
        genesis_hash: session.state().genesis_hash,
        catalog_id: session.state().catalog_id,
        hub_id: health.hub_id,
        hub_origin: health.hub_origin,
        active_key,
        overlap_key,
        last_receipt: None,
    })
}

fn decode_pinned_key(info: HealthKeyInfo) -> Result<PinnedHubKey, String> {
    let pubkey: [u8; 32] =
        decode_lower_hex_fixed(&info.ed25519_pubkey).map_err(|e| format!("hub key pubkey: {e}"))?;
    Ok(PinnedHubKey {
        key_id: info.key_id,
        ed25519_pubkey: pubkey,
        not_after: info.not_after,
    })
}

fn register_catalog_request(
    env: &Env,
    client: &HubClient,
    identity: &Identity,
    session: &Session,
    canonical_origin: &str,
    cat_id: &str,
) -> Result<HttpReply, String> {
    let rows = session.catalog().rows().map_err(|e| e.to_string())?;
    let genesis_row = rows
        .first()
        .filter(|r| r.seq == 1)
        .ok_or("missing genesis row")?;
    let payload = json!({
        "catalog_id": cat_id,
        "entry_b64": B64.encode(&genesis_row.entry),
        "signature": hex_lower(&genesis_row.sig),
    });
    let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut extra_headers = Vec::new();
    if let Some(token) = hub_auth::resolve_hub_bearer_token(env, canonical_origin)? {
        extra_headers.push((
            "Authorization".to_owned(),
            format!("Bearer {}", token.as_str()),
        ));
    }
    let reply = client.request_signed(
        identity,
        "POST",
        "/v2/catalogs",
        "",
        None,
        &bytes,
        &extra_headers,
    );
    for (_, mut v) in extra_headers {
        v.zeroize();
    }
    reply
}

#[derive(Deserialize)]
struct HeadRespView {
    head_seq: u64,
    head_hash: String,
    receipt: SignedReceipt,
}

#[derive(Deserialize)]
struct AppendRespView {
    head_seq: u64,
    head_hash: String,
    receipt: SignedReceipt,
}

fn check_head_matches_receipt(seq: u64, hash: &str, receipt: &SignedReceipt) -> Result<(), String> {
    if seq != receipt.head_seq || hash != receipt.head_hash {
        return Err(format!(
            "hub security error: response head ({seq}, {hash}) disagrees with signed receipt ({}, {})",
            receipt.head_seq, receipt.head_hash
        ));
    }
    Ok(())
}

fn run_push(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let common = match parse_common_only(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(mut ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    match push_session_to_hub(
        &ctx.session,
        &ctx.trust,
        &mut ctx.pin,
        &ctx.client,
        ctx.identity.identity(),
        &ctx.catalog_id,
        Some(out),
    ) {
        Ok(_) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

/// Result of comparing local catalog head against linked Hub v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubSyncCheck {
    InSync {
        origin: String,
        head_seq: u64,
    },
    PendingPush {
        origin: String,
        local_seq: u64,
        remote_seq: u64,
    },
    Behind {
        origin: String,
        local_seq: u64,
        remote_seq: u64,
    },
    Diverged {
        origin: String,
        local_seq: u64,
        remote_seq: u64,
    },
    Unlinked,
    Unknown {
        origin: Option<String>,
    },
}

/// Inspects Hub v2 remote head parity for `session` without mutating any state.
pub fn check_hub_sync(
    session: &Session,
    trust: &TrustStore,
    identity: &Identity,
    hub_origin_override: Option<&str>,
) -> HubSyncCheck {
    let Ok(Some(pin)) = trust.load_hub_pin(&session.state().genesis_hash) else {
        return HubSyncCheck::Unlinked;
    };
    if let Some(ov) = hub_origin_override
        && let Ok(parsed) = parse_hub_origin(ov)
        && parsed.canonical_origin != pin.hub_origin
    {
        return HubSyncCheck::Unknown {
            origin: Some(pin.hub_origin),
        };
    }
    let origin = pin.hub_origin.clone();
    let Ok(client) = HubClient::new(&origin) else {
        return HubSyncCheck::Unknown {
            origin: Some(origin),
        };
    };
    let catalog_id = format_uuid(&session.state().catalog_id);
    let head_path = format!("/v2/catalogs/{catalog_id}/head");
    let Ok(reply) =
        client.request_signed(identity, "GET", &head_path, "", Some(&catalog_id), &[], &[])
    else {
        return HubSyncCheck::Unknown {
            origin: Some(origin),
        };
    };
    if reply.status != 200 {
        return HubSyncCheck::Unknown {
            origin: Some(origin),
        };
    }
    let Ok(remote_head) = serde_json::from_slice::<HeadRespView>(&reply.body) else {
        return HubSyncCheck::Unknown {
            origin: Some(origin),
        };
    };
    let Ok(now_ms) = now_utc_ms() else {
        return HubSyncCheck::Unknown {
            origin: Some(origin),
        };
    };
    if verify_and_record_receipt(trust, &pin, &remote_head.receipt, session.state(), now_ms)
        .and_then(|()| {
            check_head_matches_receipt(
                remote_head.head_seq,
                &remote_head.head_hash,
                &remote_head.receipt,
            )
        })
        .is_err()
    {
        return HubSyncCheck::Unknown {
            origin: Some(origin),
        };
    }
    let local_seq = session.state().head_seq();
    let local_hash = hex_lower(&session.state().head_hash());
    match local_seq.cmp(&remote_head.head_seq) {
        std::cmp::Ordering::Equal if local_hash == remote_head.head_hash => HubSyncCheck::InSync {
            origin,
            head_seq: remote_head.head_seq,
        },
        std::cmp::Ordering::Equal => HubSyncCheck::Diverged {
            origin,
            local_seq,
            remote_seq: remote_head.head_seq,
        },
        std::cmp::Ordering::Greater => HubSyncCheck::PendingPush {
            origin,
            local_seq,
            remote_seq: remote_head.head_seq,
        },
        std::cmp::Ordering::Less => HubSyncCheck::Behind {
            origin,
            local_seq,
            remote_seq: remote_head.head_seq,
        },
    }
}

/// Pushes local entries for an open `Session` to its pinned Hub v2 origin and verifies remote parity.
///
/// # Errors
/// Returns an error message if unlinked, hub origin mismatches pin, hub is ahead/diverged, or upload fails.
pub fn sync_catalog_to_hub(
    session: &Session,
    trust: &TrustStore,
    identity: &Identity,
    hub_origin_override: Option<&str>,
) -> Result<u64, String> {
    let mut pin = trust
        .load_hub_pin(&session.state().genesis_hash)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "catalog is not linked to any hub; run `envs hub link` first".to_owned())?;
    if let Some(ov) = hub_origin_override {
        let parsed = parse_hub_origin(ov)?;
        if parsed.canonical_origin != pin.hub_origin {
            return Err(format!(
                "--hub-origin `{}` does not match linked hub `{}`",
                parsed.canonical_origin, pin.hub_origin
            ));
        }
    }
    let client = HubClient::new(&pin.hub_origin)?;
    let catalog_id = format_uuid(&session.state().catalog_id);
    push_session_to_hub(
        session,
        trust,
        &mut pin,
        &client,
        identity,
        &catalog_id,
        None,
    )
}

#[allow(clippy::too_many_lines)]
fn push_session_to_hub(
    session: &Session,
    trust: &TrustStore,
    pin: &mut HubPinRecord,
    client: &HubClient,
    identity: &Identity,
    catalog_id: &str,
    out: Option<&mut dyn Write>,
) -> Result<u64, String> {
    let head_path = format!("/v2/catalogs/{catalog_id}/head");
    let head_reply =
        client.request_signed(identity, "GET", &head_path, "", Some(catalog_id), &[], &[])?;
    if head_reply.status != 200 {
        let (code, message, _) = head_reply.parse_error();
        return Err(format!(
            "hub error ({}, {code}): {message}",
            head_reply.status
        ));
    }
    let remote_head = serde_json::from_slice::<HeadRespView>(&head_reply.body)
        .map_err(|_| "malformed /head response".to_owned())?;
    let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
    verify_and_record_receipt(trust, pin, &remote_head.receipt, session.state(), now_ms)?;
    check_head_matches_receipt(
        remote_head.head_seq,
        &remote_head.head_hash,
        &remote_head.receipt,
    )?;
    *pin = trust
        .load_hub_pin(&pin.genesis_hash)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "pinned hub record missing after advance".to_owned())?;

    let local_seq = session.state().head_seq();
    if remote_head.head_seq > local_seq {
        return Err(format!(
            "hub has newer entries (remote seq {} > local seq {local_seq}); run `envs hub pull` first",
            remote_head.head_seq
        ));
    }
    if remote_head.head_seq == local_seq {
        if remote_head.head_hash != hex_lower(&session.state().head_hash()) {
            return Err(format!(
                "hub security error: head hash diverged at seq {local_seq}"
            ));
        }
        if let Some(w) = out {
            let _ = writeln!(w, "already in sync at seq {local_seq}");
        }
        return Ok(local_seq);
    }

    if session
        .state()
        .hash_at(remote_head.head_seq)
        .map(|h| hex_lower(&h))
        .as_deref()
        != Some(&remote_head.head_hash)
    {
        return Err(format!(
            "local log diverged from hub at seq {}; cannot fast-forward",
            remote_head.head_seq
        ));
    }
    let all_rows = session
        .catalog()
        .rows()
        .map_err(|_| "failed reading local catalog entries".to_owned())?;
    let delta: Vec<LogRow> = all_rows
        .into_iter()
        .filter(|r| r.seq > remote_head.head_seq)
        .collect();
    let payload = build_append_payload_raw(
        session,
        remote_head.head_seq,
        &remote_head.head_hash,
        &delta,
    )?;
    let entries_path = format!("/v2/catalogs/{catalog_id}/entries");
    let reply = client.request_signed(
        identity,
        "POST",
        &entries_path,
        "",
        Some(catalog_id),
        &payload,
        &[],
    )?;
    if reply.status != 200 {
        if let (_, _, Some(conflict_receipt)) = reply.parse_error() {
            let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
            verify_and_record_receipt(trust, pin, &conflict_receipt, session.state(), now_ms)?;
        }
        let (code, message, _) = reply.parse_error();
        return Err(format!("hub error ({}, {code}): {message}", reply.status));
    }
    let resp = serde_json::from_slice::<AppendRespView>(&reply.body)
        .map_err(|_| "malformed append response from hub".to_owned())?;
    let expected_hash = hex_lower(&session.state().head_hash());
    let expected_seq = session.state().head_seq();
    let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
    verify_and_record_receipt(trust, pin, &resp.receipt, session.state(), now_ms)?;
    check_head_matches_receipt(resp.head_seq, &resp.head_hash, &resp.receipt)?;
    if resp.head_seq != expected_seq || resp.head_hash != expected_hash {
        return Err(format!(
            "hub security error: appended head ({}, {}) disagrees with local head ({expected_seq}, {expected_hash})",
            resp.head_seq, resp.head_hash
        ));
    }
    if let Some(w) = out {
        let _ = writeln!(
            w,
            "pushed {} entries (head seq {})",
            delta.len(),
            resp.head_seq
        );
    }
    Ok(resp.head_seq)
}

fn build_append_payload_raw(
    session: &Session,
    expected_head_seq: u64,
    expected_head_hash: &str,
    delta: &[LogRow],
) -> Result<Vec<u8>, String> {
    let mut live_blobs: BTreeMap<Hash, Vec<u8>> = BTreeMap::new();
    for row in delta {
        let entry = decode_entry(&row.entry).map_err(|e| format!("decode local entry: {e:?}"))?;
        for op in entry.ops {
            if let Op::VersionPut { payload_hash, .. } = op
                && !live_blobs.contains_key(&payload_hash)
                && let Some(bytes) = session
                    .catalog()
                    .blob(&payload_hash)
                    .map_err(|e| e.to_string())?
            {
                live_blobs.insert(payload_hash, bytes);
            }
        }
    }
    let entries_json: Vec<_> = delta
        .iter()
        .map(|r| {
            json!({
                "entry_b64": B64.encode(&r.entry),
                "signature": hex_lower(&r.sig),
            })
        })
        .collect();
    let blobs_json: Vec<_> = live_blobs
        .iter()
        .map(|(h, bytes)| {
            json!({
                "sha256": hex_lower(h),
                "bytes_b64": B64.encode(bytes),
            })
        })
        .collect();
    serde_json::to_vec(&json!({
        "expected_head_seq": expected_head_seq,
        "expected_head_hash": expected_head_hash,
        "entries": entries_json,
        "blobs": blobs_json,
    }))
    .map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct EntryWireItem {
    seq: u64,
    entry_b64: String,
    signature: String,
}

#[derive(Deserialize)]
struct GetEntriesWire {
    entries: Vec<EntryWireItem>,
    receipt: SignedReceipt,
}

fn run_pull(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let common = match parse_common_only(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(mut ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let mut after_seq = ctx.session.state().head_seq();
    let mut rows = Vec::new();
    let mut pages = 0usize;
    let path = format!("/v2/catalogs/{}/entries", ctx.catalog_id);
    let latest_receipt = loop {
        pages += 1;
        if pages > MAX_PULL_PAGES {
            let _ = writeln!(
                err,
                "envs: hub exceeded maximum paginated pull limit ({MAX_PULL_PAGES})"
            );
            return ExitCode::FAILURE;
        }
        let query = format!("after_seq={after_seq}&limit=100");
        let reply = match ctx.signed("GET", &path, &query, &[]) {
            Ok(r) => r,
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::FAILURE;
            }
        };
        if reply.status != 200 {
            return report_http_err(&reply, err);
        }
        let Ok(page) = serde_json::from_slice::<GetEntriesWire>(&reply.body) else {
            let _ = writeln!(err, "envs: malformed /entries response");
            return ExitCode::FAILURE;
        };
        if let Err(msg) = ctx.verify_receipt(&page.receipt) {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
        let Ok(next_after) = decode_pulled_page(after_seq, &page.entries, &mut rows, err) else {
            return ExitCode::FAILURE;
        };
        let done = page.entries.len() < 100;
        after_seq = next_after.unwrap_or(after_seq);
        if done {
            break page.receipt;
        }
    };
    apply_pulled_entries(&mut ctx, &rows, &latest_receipt, out, err)
}

fn decode_pulled_page(
    start_after: u64,
    items: &[EntryWireItem],
    rows: &mut Vec<LogRow>,
    err: &mut impl Write,
) -> Result<Option<u64>, ()> {
    let mut expected = start_after.checked_add(1).ok_or(())?;
    let mut max_seq = None;
    for item in items {
        if item.seq != expected {
            let _ = writeln!(
                err,
                "envs: hub security error: non-contiguous entry seq {} (expected {expected})",
                item.seq
            );
            return Err(());
        }
        let Ok(entry_bytes) = B64.decode(&item.entry_b64) else {
            let _ = writeln!(err, "envs: invalid base64 in remote entry");
            return Err(());
        };
        let Ok(sig) = decode_lower_hex_fixed::<64>(&item.signature) else {
            let _ = writeln!(err, "envs: invalid signature hex in remote entry");
            return Err(());
        };
        rows.push(LogRow {
            seq: item.seq,
            entry: entry_bytes,
            sig,
        });
        max_seq = Some(item.seq);
        expected = expected.checked_add(1).ok_or(())?;
    }
    Ok(max_seq)
}

fn apply_pulled_entries(
    ctx: &mut HubCtx,
    rows: &[LogRow],
    receipt: &SignedReceipt,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let applied = if rows.is_empty() {
        0
    } else {
        let blobs = match fetch_missing_live_blobs(ctx, rows) {
            Ok(b) => b,
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::FAILURE;
            }
        };
        match ctx.session.apply_remote_batch(rows, &blobs) {
            Ok(n) => n,
            Err(e) => return report_store_error(err, &e),
        }
    };
    let Ok(rcpt_hash) = decode_lower_hex_fixed::<32>(&receipt.head_hash) else {
        let _ = writeln!(err, "envs: malformed receipt head_hash");
        return ExitCode::FAILURE;
    };
    if ctx.session.state().head_seq() < receipt.head_seq
        || ctx.session.state().hash_at(receipt.head_seq) != Some(rcpt_hash)
    {
        let _ = writeln!(
            err,
            "envs: hub security error: server receipt head seq {} / hash incomplete or withheld (local seq {})",
            receipt.head_seq,
            ctx.session.state().head_seq()
        );
        return ExitCode::FAILURE;
    }
    if applied == 0 {
        let _ = writeln!(
            out,
            "already in sync at seq {}",
            ctx.session.state().head_seq()
        );
    } else {
        let _ = writeln!(
            out,
            "pulled {applied} entries (head seq {})",
            ctx.session.state().head_seq()
        );
    }
    ExitCode::SUCCESS
}

fn fetch_missing_live_blobs(
    ctx: &HubCtx,
    rows: &[LogRow],
) -> Result<BTreeMap<Hash, Vec<u8>>, String> {
    let mut sim = ctx.session.state().clone();
    for row in rows {
        replay::apply(&mut sim, row).map_err(|e| format!("remote entry replay failed: {e}"))?;
    }
    let mut blobs = BTreeMap::new();
    for sec in sim.secrets.values() {
        for ver in &sec.versions {
            if ver.state == State::Destroyed || blobs.contains_key(&ver.payload_hash) {
                continue;
            }
            if ctx
                .session
                .catalog()
                .blob(&ver.payload_hash)
                .map_err(|e| e.to_string())?
                .is_some()
            {
                continue;
            }
            let h_hex = hex_lower(&ver.payload_hash);
            let path = format!("/v2/catalogs/{}/blobs/{h_hex}", ctx.catalog_id);
            let reply = ctx.signed("GET", &path, "", &[])?;
            if reply.status != 200 {
                let (code, message, _) = reply.parse_error();
                return Err(format!(
                    "blob fetch failed ({}, {code}): {message}",
                    reply.status
                ));
            }
            blobs.insert(ver.payload_hash, reply.body);
        }
    }
    Ok(blobs)
}

#[derive(Deserialize)]
struct MetaEntitlementView {
    entitled_until: Option<String>,
    team_sharing: bool,
    sync_paused: bool,
}

#[derive(Deserialize)]
struct MetadataView {
    head_seq: u64,
    set_count: usize,
    member_count: usize,
    entitlement: Option<MetaEntitlementView>,
    schedules: Vec<serde_json::Value>,
}

fn run_status(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let common = match parse_common_only(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(mut ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let head_reply = match ctx.signed(
        "GET",
        &format!("/v2/catalogs/{}/head", ctx.catalog_id),
        "",
        &[],
    ) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if head_reply.status != 200 {
        return report_http_err(&head_reply, err);
    }
    let Ok(head) = serde_json::from_slice::<HeadRespView>(&head_reply.body) else {
        let _ = writeln!(err, "envs: malformed /head JSON from hub");
        return ExitCode::FAILURE;
    };
    if let Err(msg) = ctx
        .verify_receipt(&head.receipt)
        .and_then(|()| check_head_matches_receipt(head.head_seq, &head.head_hash, &head.receipt))
    {
        let _ = writeln!(err, "envs: {msg}");
        return ExitCode::FAILURE;
    }
    let meta_reply = match ctx.signed(
        "GET",
        &format!("/v2/catalogs/{}/metadata", ctx.catalog_id),
        "",
        &[],
    ) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if meta_reply.status != 200 {
        return report_http_err(&meta_reply, err);
    }
    let Ok(meta) = serde_json::from_slice::<MetadataView>(&meta_reply.body) else {
        let _ = writeln!(err, "envs: malformed /metadata JSON from hub");
        return ExitCode::FAILURE;
    };
    print_status_summary(&ctx, &head, &meta, out);
    ExitCode::SUCCESS
}

fn print_status_summary(
    ctx: &HubCtx,
    head: &HeadRespView,
    meta: &MetadataView,
    out: &mut impl Write,
) {
    let local_seq = ctx.session.state().head_seq();
    let local_hash = hex_lower(&ctx.session.state().head_hash());
    let state_label = match local_seq.cmp(&head.head_seq) {
        std::cmp::Ordering::Equal if local_hash == head.head_hash => "in-sync",
        std::cmp::Ordering::Equal => "diverged",
        std::cmp::Ordering::Greater => "ahead",
        std::cmp::Ordering::Less => "behind",
    };
    let paused = meta.entitlement.as_ref().is_some_and(|e| e.sync_paused);
    let team_sharing = meta.entitlement.as_ref().is_some_and(|e| e.team_sharing);
    let until = meta
        .entitlement
        .as_ref()
        .and_then(|e| e.entitled_until.as_deref())
        .unwrap_or("none");
    let _ = writeln!(
        out,
        "hub_id: {}\nhub_origin: {}\ncatalog_id: {}\nsync_state: {state_label}\n\
         local_head_seq: {local_seq}\nremote_head_seq: {}\nmeta_head_seq: {}\n\
         sets: {}\nmembers: {}\nschedules: {}\nsync_paused: {paused}\nteam_sharing: {team_sharing}\n\
         entitled_until: {until}",
        ctx.pin.hub_id,
        ctx.pin.hub_origin,
        ctx.catalog_id,
        head.head_seq,
        meta.head_seq,
        meta.set_count,
        meta.member_count,
        meta.schedules.len()
    );
}

#[derive(Deserialize)]
struct RefreshRespView {
    ok: bool,
    catalog_id: String,
    sync_paused: bool,
}

fn run_refresh(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let common = match parse_common_only(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_hub_ctx(&common, env, input, err) else {
        return ExitCode::FAILURE;
    };
    let token = match hub_auth::resolve_hub_bearer_token(env, &ctx.pin.hub_origin) {
        Ok(Some(t)) => t,
        Ok(None) => {
            let _ = writeln!(
                err,
                "envs: hub refresh requires bearer authentication; run `envs hub auth login {} --issuer <url> --client-id <id>` or set ENVS_HUB_BEARER_TOKEN",
                ctx.pin.hub_origin
            );
            return ExitCode::FAILURE;
        }
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(body) = serde_json::to_vec(&json!({ "catalog_id": ctx.catalog_id })) else {
        let _ = writeln!(err, "envs: cannot serialize refresh payload");
        return ExitCode::FAILURE;
    };
    let mut extra_headers = vec![(
        "Authorization".to_owned(),
        format!("Bearer {}", token.as_str()),
    )];
    let reply_res = ctx.client.request_signed(
        ctx.identity.identity(),
        "POST",
        "/v2/entitlements/refresh",
        "",
        None,
        &body,
        &extra_headers,
    );
    for (_, mut v) in extra_headers.drain(..) {
        v.zeroize();
    }
    let reply = match reply_res {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if reply.status != 200 {
        return report_http_err(&reply, err);
    }
    let Ok(resp) = serde_json::from_slice::<RefreshRespView>(&reply.body) else {
        let _ = writeln!(
            err,
            "envs: malformed /v2/entitlements/refresh JSON from hub"
        );
        return ExitCode::FAILURE;
    };
    if !resp.ok || resp.catalog_id != ctx.catalog_id {
        let _ = writeln!(
            err,
            "envs: /v2/entitlements/refresh rejected or mismatched catalog"
        );
        return ExitCode::FAILURE;
    }
    let _ = writeln!(
        out,
        "catalog_id: {}\nsync_paused: {}",
        resp.catalog_id, resp.sync_paused
    );
    ExitCode::SUCCESS
}
