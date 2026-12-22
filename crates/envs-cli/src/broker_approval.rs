//! P1 Owner batch approval bundles, Broker usage/unused analytics,
//! and secret rotation freshness reporting (`broker-v1.2`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::form_urlencoded;
use zeroize::Zeroize;

use envs_core::op::{Role, State};
use envs_crypto::ctx::ctx;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::identity::{Identity, verify as verify_ed25519};
use envs_crypto::kdf::sha256;
use envs_crypto::random;
use envs_server::error::{format_utc_rfc3339_ms, now_utc_ms};
use envs_server::protocol::{
    decode_lower_hex_fixed as decode_hex_key, parse_timestamp_rfc3339_ms, parse_uuidv7_strict,
};
use envs_store::ids::uuid_v7;
use envs_store::read::{aliases, open_version};
use envs_store::{Session, Unlock};

use crate::args::Env;
use crate::broker_client::{BrokerClient, resolve_broker_origin};
use crate::broker_reconcile::{
    DesiredState, ReconcileReport, ReportItem, ReportSummary, ValidatedManifest, ValidatedPolicy,
    read_and_validate_manifest,
};
use crate::catalog::{
    CommonOpts, consume_common_flag, load_optional_profile, open_session, open_to_others,
    report_read_error, resolve_catalog_path, same_regular_file, state_dir_path,
    unlock_resolved_identity,
};
use crate::hub_client::format_uuid;

pub const APPROVAL_REQUEST_SCHEMA: &str = "envs.broker.approval-request.v1";
pub const APPROVAL_BUNDLE_SCHEMA: &str = "envs.broker.approval-bundle.v1";
pub const ROTATION_STATUS_SCHEMA: &str = "envs.broker.rotation-status.v1";
const DEFAULT_APPROVAL_TTL_SECS: u64 = 1800;
const MAX_APPROVAL_TTL_SECS: u64 = 86_400;
const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;

pub const APPROVAL_USAGE: &str = "\
Usage: envs broker approval sign --in <request.json> --out <bundle.json> [--json] [common]
       envs broker approval verify --in <bundle.json> [--file <manifest>] [--json] [common]\n";

pub const USAGE_CMD_USAGE: &str = "\
Usage: envs broker usage [--repo-id <id>] [--unused-days <n>] [--unused-since <rfc3339>] [--broker <url>] [--json] [common]\n";

pub const ROTATION_CMD_USAGE: &str = "\
Usage: envs broker rotation-status [--repo-id <id>] [--policy-id <uuid>] [--broker <url>] [--json] [common]\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_field_names)]
pub struct ApprovalRequest {
    pub schema_version: String,
    pub approval_request_id: String,
    pub catalog_id: String,
    pub catalog_head_seq: u64,
    pub manifest_hash: String,
    pub plan_hash: String,
    pub summary: ReportSummary,
    pub items: Vec<ReportItem>,
    pub canonical_manifest_json: String,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalBundle {
    pub schema_version: String,
    pub request: ApprovalRequest,
    pub owner_fingerprint: String,
    pub nonce: String,
    pub signed_at: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsumedApprovalRecord {
    approval_request_id: String,
    nonce: String,
    plan_hash: String,
    consumed_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ApprovalReplayJournal {
    consumed_requests: BTreeMap<String, ConsumedApprovalRecord>,
    consumed_nonces: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedApproval {
    pub approval_request_id: String,
    pub owner_fingerprint: String,
    pub nonce: String,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
struct UsagePolicyResp {
    policy_id: String,
    #[serde(default)]
    policy_key: Option<String>,
    policy_version: u64,
    set_id: String,
    set_name: String,
    repository_id: String,
    allowed_keys: Vec<String>,
    #[serde(default)]
    last_allow_at: Option<String>,
    #[serde(default)]
    last_allow_run_id: Option<String>,
    #[serde(default)]
    last_catalog_head_seq: Option<u64>,
    #[serde(default)]
    last_secret_versions: Option<BTreeMap<String, u64>>,
}

#[derive(Debug, Clone, Deserialize)]
struct UsageReportResp {
    policies: Vec<UsagePolicyResp>,
}

#[derive(Debug, Serialize)]
struct RotationKeyReport {
    key_name: String,
    current_version: Option<u64>,
    last_issued_version: Option<u64>,
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct RotationPolicyReport {
    policy_id: String,
    policy_key: Option<String>,
    policy_version: u64,
    repository_id: String,
    set_id: String,
    set_name: String,
    last_allow_at: Option<String>,
    last_allow_run_id: Option<String>,
    last_catalog_head_seq: Option<u64>,
    keys: Vec<RotationKeyReport>,
}

#[derive(Debug, Serialize)]
struct RotationSummaryReport {
    policies_checked: usize,
    up_to_date_keys: usize,
    stale_keys: usize,
    never_issued_keys: usize,
    missing_keys: usize,
    unknown_keys: usize,
    unknown_issued_keys: usize,
}

#[derive(Debug, Serialize)]
struct RotationStatusReport {
    schema_version: &'static str,
    catalog_id: String,
    catalog_head_seq: u64,
    summary: RotationSummaryReport,
    policies: Vec<RotationPolicyReport>,
}

fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = map.get(k) {
                    sorted.insert(k.clone(), canonicalize_value(v));
                }
            }
            Value::Object(sorted)
        }
        other => other.clone(),
    }
}

pub fn to_canonical_json(val: &Value) -> Result<String, String> {
    serde_json::to_string(&canonicalize_value(val)).map_err(|e| e.to_string())
}

pub fn canonical_manifest_string(
    catalog_id: &str,
    policies: &[ValidatedPolicy],
) -> Result<String, String> {
    let mut items = Vec::with_capacity(policies.len());
    for p in policies {
        let mut sorted_keys = p.allowed_keys.clone();
        sorted_keys.sort();
        sorted_keys.dedup();
        let state_str = match p.state {
            DesiredState::Present => "present",
            DesiredState::Absent => "absent",
        };
        items.push(json!({
            "binding_id": p.binding_id,
            "policy_key": p.policy_key,
            "state": state_str,
            "expected_policy_version": p.expected_policy_version,
            "owner_id": p.owner_id,
            "repo_id": p.repo_id,
            "workflow_ref": p.workflow_ref,
            "job_workflow_ref": p.job_workflow_ref,
            "git_ref": p.git_ref,
            "event_name": p.event_name,
            "environment": p.environment,
            "runner_environment": p.runner_environment,
            "set_name": p.set_name,
            "allowed_keys": sorted_keys,
        }));
    }
    to_canonical_json(&json!({
        "catalog_id": catalog_id,
        "policies": items,
    }))
}

pub fn compute_manifest_hash(
    catalog_id: &str,
    policies: &[ValidatedPolicy],
) -> Result<(String, String), String> {
    let canonical = canonical_manifest_string(catalog_id, policies)?;
    let digest = sha256(&ctx("broker-v1.2-manifest", &[canonical.as_bytes()]));
    Ok((canonical, format!("sha256:{}", hex_lower(&digest))))
}

pub fn build_approval_request(
    manifest: &ValidatedManifest,
    plan: &ReconcileReport,
    ttl_seconds: Option<u64>,
) -> Result<ApprovalRequest, String> {
    let ttl = ttl_seconds.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
    if !(60..=MAX_APPROVAL_TTL_SECS).contains(&ttl) {
        return Err(format!(
            "--ttl-seconds must be between 60 and {MAX_APPROVAL_TTL_SECS}"
        ));
    }
    let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
    let ttl_ms = i64::try_from(ttl)
        .map_err(|_| "ttl_seconds overflow".to_owned())?
        .checked_mul(1000)
        .ok_or("ttl_seconds overflow")?;
    let expires_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or("expires_at timestamp overflow")?;
    let created_at = format_utc_rfc3339_ms(now_ms).map_err(|e| e.to_string())?;
    let expires_at = format_utc_rfc3339_ms(expires_ms).map_err(|e| e.to_string())?;
    let (canonical_manifest_json, manifest_hash) =
        compute_manifest_hash(&manifest.catalog_id, &manifest.policies)?;

    Ok(ApprovalRequest {
        schema_version: APPROVAL_REQUEST_SCHEMA.to_owned(),
        approval_request_id: format_uuid(&uuid_v7().map_err(|e| e.to_string())?),
        catalog_id: plan.catalog_id.clone(),
        catalog_head_seq: plan.catalog_head_seq,
        manifest_hash,
        plan_hash: plan.plan_hash.clone(),
        summary: plan.summary.clone(),
        items: plan.items.clone(),
        canonical_manifest_json,
        created_at,
        expires_at,
    })
}

fn approval_signing_input(req: &ApprovalRequest) -> Result<Vec<u8>, String> {
    let req_val = serde_json::to_value(req).map_err(|e| e.to_string())?;
    let canonical = to_canonical_json(&req_val)?;
    Ok(ctx("broker-v1.2-approval", &[canonical.as_bytes()]))
}

pub fn write_private_json_file<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if fs::symlink_metadata(parent).is_err() {
        let mut db = DirBuilder::new();
        db.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(parent)
            .map_err(|e| format!("cannot create output directory: {e}"))?;
    }
    let dir_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot inspect output directory: {e}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("output directory must be a real directory".to_owned());
    }
    let rand_suffix: [u8; 8] = random::bytes().map_err(|e| format!("rng failed: {e}"))?;
    let tmp = parent.join(format!(".envs-tmp-{}", hex_lower(&rand_suffix)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("cannot create temp file: {e}"))?;
    if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write temp file: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot install output file: {e}")
    })
}

fn read_bounded_json_file<T: for<'de> Deserialize<'de>>(
    path: &Path,
    label: &str,
) -> Result<T, String> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| format!("cannot inspect {label}: {e}"))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    let file = File::open(path).map_err(|e| format!("cannot open {label}: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot stat {label}: {e}"))?;
    if !same_regular_file(&lmeta, &fmeta) {
        return Err(format!("{label} changed while opening"));
    }
    let mut buf = Vec::new();
    file.take(u64::try_from(MAX_ARTIFACT_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if buf.len() > MAX_ARTIFACT_BYTES {
        return Err(format!("{label} exceeds size limit"));
    }
    serde_json::from_slice(&buf).map_err(|e| format!("invalid {label} JSON: {e}"))
}

fn load_replay_journal(path: &Path) -> Result<ApprovalReplayJournal, String> {
    let Ok(lmeta) = fs::symlink_metadata(path) else {
        return Ok(ApprovalReplayJournal::default());
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() || open_to_others(&lmeta) {
        return Err("approval replay journal must be a private regular file".to_owned());
    }
    read_bounded_json_file(path, "approval replay journal")
}

pub(crate) fn parse_rfc3339_utc_ms_flex(s: &str) -> Result<i64, String> {
    if let Ok(ms) = parse_timestamp_rfc3339_ms(s) {
        return Ok(ms);
    }
    if s.len() == 20 && s.ends_with('Z') {
        let with_ms = format!("{}.000Z", &s[..19]);
        if let Ok(ms) = parse_timestamp_rfc3339_ms(&with_ms) {
            return Ok(ms);
        }
    }
    Err(format!(
        "invalid RFC3339 UTC timestamp `{}`",
        s.escape_debug()
    ))
}

pub fn sign_approval_request(
    session: &Session,
    signer: &Identity,
    req: &ApprovalRequest,
    now_ms: i64,
) -> Result<ApprovalBundle, String> {
    if req.schema_version != APPROVAL_REQUEST_SCHEMA {
        return Err(format!(
            "unsupported approval_request schema `{}`",
            req.schema_version
        ));
    }
    parse_uuidv7_strict(&req.approval_request_id)
        .map_err(|_| "invalid approval_request_id UUIDv7".to_owned())?;
    let catalog_id = format_uuid(&session.state().catalog_id);
    if req.catalog_id != catalog_id {
        return Err(format!(
            "approval request catalog_id `{}` does not match open catalog `{catalog_id}`",
            req.catalog_id
        ));
    }
    let owner_fp = signer.fingerprint();
    let Some(id_rec) = session.state().identities.get(&owner_fp) else {
        return Err("signing identity is not a member of this catalog".to_owned());
    };
    if id_rec.role != Some(Role::Owner) {
        return Err("only an active catalog Owner may sign approval requests".to_owned());
    }
    let expires_ms = parse_rfc3339_utc_ms_flex(&req.expires_at)
        .map_err(|_| "invalid expires_at timestamp in approval request".to_owned())?;
    if now_ms >= expires_ms {
        return Err("approval request has already expired".to_owned());
    }
    let signing_msg = approval_signing_input(req)?;
    let sig_bytes = signer.sign(&signing_msg);
    let nonce_bytes: [u8; 24] = random::bytes().map_err(|e| format!("rng failed: {e}"))?;
    let signed_at = format_utc_rfc3339_ms(now_ms).map_err(|e| e.to_string())?;
    Ok(ApprovalBundle {
        schema_version: APPROVAL_BUNDLE_SCHEMA.to_owned(),
        request: req.clone(),
        owner_fingerprint: owner_fp,
        nonce: hex_lower(&nonce_bytes),
        signed_at,
        signature_hex: hex_lower(&sig_bytes),
    })
}

pub fn approval_journal_path(state_dir: &Path, catalog_id: &str) -> PathBuf {
    state_dir
        .join("broker-approvals")
        .join(format!("{catalog_id}.json"))
}

pub fn verify_approval_bundle_file(
    path: &Path,
    session: &Session,
    state_dir: &Path,
    manifest: Option<&ValidatedManifest>,
    now_ms: i64,
) -> Result<(ApprovalBundle, VerifiedApproval), (String, String)> {
    let bundle: ApprovalBundle = read_bounded_json_file(path, "approval bundle")
        .map_err(|m| ("approval_invalid".to_owned(), m))?;
    let verified = verify_approval_bundle(&bundle, session, state_dir, manifest, now_ms)?;
    Ok((bundle, verified))
}

#[allow(clippy::too_many_lines)]
pub fn verify_approval_bundle(
    bundle: &ApprovalBundle,
    session: &Session,
    state_dir: &Path,
    manifest: Option<&ValidatedManifest>,
    now_ms: i64,
) -> Result<VerifiedApproval, (String, String)> {
    if bundle.schema_version != APPROVAL_BUNDLE_SCHEMA
        || bundle.request.schema_version != APPROVAL_REQUEST_SCHEMA
    {
        return Err((
            "approval_invalid_schema".to_owned(),
            "unsupported approval bundle or request schema".to_owned(),
        ));
    }
    if parse_uuidv7_strict(&bundle.request.approval_request_id).is_err() {
        return Err((
            "approval_invalid".to_owned(),
            "invalid approval_request_id UUIDv7".to_owned(),
        ));
    }
    if bundle.nonce.len() < 16
        || bundle.nonce.len() > 64
        || !bundle
            .nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err((
            "approval_invalid".to_owned(),
            "malformed approval nonce".to_owned(),
        ));
    }

    let catalog_id = format_uuid(&session.state().catalog_id);
    if bundle.request.catalog_id != catalog_id {
        return Err((
            "approval_catalog_mismatch".to_owned(),
            format!(
                "bundle catalog_id `{}` != `{catalog_id}`",
                bundle.request.catalog_id
            ),
        ));
    }

    let expires_ms = parse_rfc3339_utc_ms_flex(&bundle.request.expires_at).map_err(|_| {
        (
            "approval_invalid".to_owned(),
            "invalid expires_at timestamp in bundle".to_owned(),
        )
    })?;
    if now_ms >= expires_ms {
        return Err((
            "approval_expired".to_owned(),
            "approval bundle has expired; regenerate plan and obtain a new Owner signature"
                .to_owned(),
        ));
    }

    let Some(id_rec) = session.state().identities.get(&bundle.owner_fingerprint) else {
        return Err((
            "approval_signature_invalid".to_owned(),
            "bundle signer is not a member of this catalog".to_owned(),
        ));
    };
    if id_rec.role != Some(Role::Owner) {
        return Err((
            "approval_signature_invalid".to_owned(),
            "bundle signer is not an active catalog Owner".to_owned(),
        ));
    }
    let sig_arr: [u8; 64] = decode_hex_key::<64>(&bundle.signature_hex).map_err(|_| {
        (
            "approval_signature_invalid".to_owned(),
            "malformed Ed25519 signature hex".to_owned(),
        )
    })?;
    let msg =
        approval_signing_input(&bundle.request).map_err(|m| ("approval_invalid".to_owned(), m))?;
    if verify_ed25519(&id_rec.ed25519, &msg, &sig_arr).is_err() {
        return Err((
            "approval_signature_invalid".to_owned(),
            "Owner Ed25519 signature verification failed".to_owned(),
        ));
    }

    let self_digest = sha256(&ctx(
        "broker-v1.2-manifest",
        &[bundle.request.canonical_manifest_json.as_bytes()],
    ));
    if format!("sha256:{}", hex_lower(&self_digest)) != bundle.request.manifest_hash {
        return Err((
            "approval_manifest_mismatch".to_owned(),
            "approval request canonical_manifest_json does not match manifest_hash".to_owned(),
        ));
    }

    if let Some(m) = manifest {
        let (_, manifest_hash) = compute_manifest_hash(&m.catalog_id, &m.policies)
            .map_err(|m| ("approval_invalid".to_owned(), m))?;
        if manifest_hash != bundle.request.manifest_hash {
            return Err((
                "approval_manifest_mismatch".to_owned(),
                "manifest content differs from signed approval request".to_owned(),
            ));
        }
    }

    let jpath = approval_journal_path(state_dir, &catalog_id);
    let journal =
        load_replay_journal(&jpath).map_err(|m| ("approval_journal_error".to_owned(), m))?;
    if journal
        .consumed_requests
        .contains_key(&bundle.request.approval_request_id)
        || journal.consumed_nonces.contains(&bundle.nonce)
    {
        return Err((
            "approval_replayed".to_owned(),
            "approval bundle request_id or nonce has already been consumed".to_owned(),
        ));
    }

    Ok(VerifiedApproval {
        approval_request_id: bundle.request.approval_request_id.clone(),
        owner_fingerprint: bundle.owner_fingerprint.clone(),
        nonce: bundle.nonce.clone(),
        plan_hash: bundle.request.plan_hash.clone(),
    })
}

fn open_approval_journal_lock(state_dir: &Path, catalog_id: &str) -> Result<File, String> {
    let dir = state_dir.join("broker-approvals");
    if fs::symlink_metadata(&dir).is_err() {
        let mut db = DirBuilder::new();
        db.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(&dir)
            .map_err(|e| format!("cannot create approval lock dir: {e}"))?;
    }
    let dir_meta =
        fs::symlink_metadata(&dir).map_err(|e| format!("cannot stat approval lock dir: {e}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() || open_to_others(&dir_meta) {
        return Err("approval lock dir must be private directory".to_owned());
    }
    let lock_path = dir.join(format!("{catalog_id}.lock"));
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file() || open_to_others(&meta))
    {
        return Err("approval lock file must be private regular file".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = opts
        .open(&lock_path)
        .map_err(|e| format!("cannot open approval lock: {e}"))?;
    lock_file
        .lock()
        .map_err(|e| format!("cannot lock approval journal: {e}"))?;
    Ok(lock_file)
}

pub fn consume_verified_approval(
    state_dir: &Path,
    catalog_id: &str,
    verified: &VerifiedApproval,
    now_ms: i64,
) -> Result<(), (String, String)> {
    let _lock = open_approval_journal_lock(state_dir, catalog_id)
        .map_err(|m| ("approval_journal_error".to_owned(), m))?;
    let jpath = approval_journal_path(state_dir, catalog_id);
    let mut journal =
        load_replay_journal(&jpath).map_err(|m| ("approval_journal_error".to_owned(), m))?;
    if journal
        .consumed_requests
        .contains_key(&verified.approval_request_id)
        || journal.consumed_nonces.contains(&verified.nonce)
    {
        return Err((
            "approval_replayed".to_owned(),
            "approval bundle request_id or nonce has already been consumed".to_owned(),
        ));
    }
    let consumed_at = format_utc_rfc3339_ms(now_ms)
        .map_err(|e| ("approval_journal_error".to_owned(), e.to_string()))?;
    journal.consumed_nonces.insert(verified.nonce.clone());
    journal.consumed_requests.insert(
        verified.approval_request_id.clone(),
        ConsumedApprovalRecord {
            approval_request_id: verified.approval_request_id.clone(),
            nonce: verified.nonce.clone(),
            plan_hash: verified.plan_hash.clone(),
            consumed_at,
        },
    );
    write_private_json_file(&jpath, &journal).map_err(|m| ("approval_journal_error".to_owned(), m))
}

pub fn run_approval(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(verb) = args.next() else {
        let _ = writeln!(err, "envs: missing approval verb\n{APPROVAL_USAGE}");
        return ExitCode::from(2);
    };
    match verb.as_str() {
        "-h" | "--help" | "help" => {
            let _ = write!(out, "{APPROVAL_USAGE}");
            ExitCode::SUCCESS
        }
        "sign" => run_approval_sign(&mut args, env, input, out, err),
        "verify" => run_approval_verify(&mut args, env, input, out, err),
        other => {
            let _ = writeln!(
                err,
                "envs: unknown approval verb `{}`\n{APPROVAL_USAGE}",
                other.escape_debug()
            );
            ExitCode::from(2)
        }
    }
}

fn next_flag(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn run_approval_sign(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(m) => {
                let _ = writeln!(err, "envs: {m}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "--in" => match next_flag(args, "--in") {
                Ok(v) => in_path = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--out" => match next_flag(args, "--out") {
                Ok(v) => out_path = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
        }
    }
    let (Some(in_p), Some(out_p)) = (in_path, out_path) else {
        let _ = writeln!(err, "envs: --in and --out are required\n{APPROVAL_USAGE}");
        return ExitCode::from(2);
    };
    let req: ApprovalRequest = match read_bounded_json_file(Path::new(&in_p), "approval request") {
        Ok(r) => r,
        Err(m) => {
            let _ = writeln!(err, "envs: {m}");
            return ExitCode::from(2);
        }
    };
    let Ok(profile) = load_optional_profile(env, err) else {
        return ExitCode::FAILURE;
    };
    let cat_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let Ok(session) = open_session(&cat_path, env, err) else {
        return ExitCode::FAILURE;
    };
    let Ok(identity) = unlock_resolved_identity(&common, env, &profile, input, err) else {
        return ExitCode::FAILURE;
    };
    let Ok(now_ms) = now_utc_ms() else {
        let _ = writeln!(err, "envs: failed reading UTC clock");
        return ExitCode::FAILURE;
    };
    let bundle = match sign_approval_request(&session, identity.identity(), &req, now_ms) {
        Ok(b) => b,
        Err(m) => {
            let _ = writeln!(err, "envs: {m}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(m) = write_private_json_file(Path::new(&out_p), &bundle) {
        let _ = writeln!(err, "envs: {m}");
        return ExitCode::FAILURE;
    }
    if json_mode {
        let _ = writeln!(
            out,
            "{}",
            json!({
                "signed": true,
                "approval_request_id": bundle.request.approval_request_id,
                "owner_fingerprint": bundle.owner_fingerprint,
                "plan_hash": bundle.request.plan_hash,
                "expires_at": bundle.request.expires_at,
                "bundle_path": out_p,
            })
        );
    } else {
        let _ = writeln!(
            out,
            "signed approval bundle `{}` -> `{out_p}` (owner={})",
            bundle.request.approval_request_id, bundle.owner_fingerprint
        );
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)]
fn run_approval_verify(
    args: &mut impl Iterator<Item = String>,
    env: &Env,
    _input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut in_path: Option<String> = None;
    let mut manifest_path: Option<String> = None;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(m) => {
                let _ = writeln!(err, "envs: {m}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "--in" => match next_flag(args, "--in") {
                Ok(v) => in_path = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--file" => match next_flag(args, "--file") {
                Ok(v) => manifest_path = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
        }
    }
    let Some(in_p) = in_path else {
        let _ = writeln!(
            err,
            "envs: --in <bundle.json> is required\n{APPROVAL_USAGE}"
        );
        return ExitCode::from(2);
    };
    let manifest = match manifest_path.as_deref() {
        Some(mp) => match read_and_validate_manifest(Some(mp)) {
            Ok(m) => Some(m),
            Err(m) => {
                let _ = writeln!(err, "envs: {m}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let Ok(profile) = load_optional_profile(env, err) else {
        return ExitCode::FAILURE;
    };
    let cat_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let Ok(session) = open_session(&cat_path, env, err) else {
        return ExitCode::FAILURE;
    };
    let Ok(sdir) = state_dir_path(env, err) else {
        return ExitCode::FAILURE;
    };
    let Ok(now_ms) = now_utc_ms() else {
        let _ = writeln!(err, "envs: failed reading UTC clock");
        return ExitCode::FAILURE;
    };
    match verify_approval_bundle_file(Path::new(&in_p), &session, sdir, manifest.as_ref(), now_ms) {
        Ok((bundle, verified)) => {
            if json_mode {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({
                        "valid": true,
                        "approval_request_id": verified.approval_request_id,
                        "owner_fingerprint": verified.owner_fingerprint,
                        "plan_hash": verified.plan_hash,
                        "expires_at": bundle.request.expires_at,
                    })
                );
            } else {
                let _ = writeln!(
                    out,
                    "verified approval bundle `{}` (owner={}, expires={})",
                    verified.approval_request_id,
                    verified.owner_fingerprint,
                    bundle.request.expires_at
                );
            }
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            if json_mode {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({ "valid": false, "error_code": code, "message": msg })
                );
            } else {
                let _ = writeln!(err, "envs: {code}: {msg}");
            }
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
pub fn run_usage(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut broker: Option<String> = None;
    let mut repo_id: Option<String> = None;
    let mut unused_days: Option<u64> = None;
    let mut unused_since: Option<String> = None;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, &mut args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(m) => {
                let _ = writeln!(err, "envs: {m}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "-h" | "--help" | "help" => {
                let _ = write!(out, "{USAGE_CMD_USAGE}");
                return ExitCode::SUCCESS;
            }
            "--broker" => match next_flag(&mut args, "--broker") {
                Ok(v) => broker = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--repo-id" => match next_flag(&mut args, "--repo-id") {
                Ok(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                    repo_id = Some(v);
                }
                Ok(_) => {
                    let _ = writeln!(err, "envs: --repo-id must be numeric");
                    return ExitCode::from(2);
                }
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--unused-days" => match next_flag(&mut args, "--unused-days") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(n) if (1..=3650).contains(&n) => unused_days = Some(n),
                    _ => {
                        let _ = writeln!(err, "envs: --unused-days must be 1..=3650");
                        return ExitCode::from(2);
                    }
                },
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--unused-since" => match next_flag(&mut args, "--unused-since") {
                Ok(v) if parse_rfc3339_utc_ms_flex(&v).is_ok() => unused_since = Some(v),
                Ok(_) => {
                    let _ = writeln!(err, "envs: --unused-since must be RFC3339 UTC timestamp");
                    return ExitCode::from(2);
                }
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
        }
    }
    if unused_days.is_some() && unused_since.is_some() {
        let _ = writeln!(err, "envs: specify either --unused-days or --unused-since");
        return ExitCode::from(2);
    }

    let Ok(profile) = load_optional_profile(env, err) else {
        return ExitCode::FAILURE;
    };
    let cat_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let Ok(session) = open_session(&cat_path, env, err) else {
        return ExitCode::FAILURE;
    };
    let Ok(identity) = unlock_resolved_identity(&common, env, &profile, input, err) else {
        return ExitCode::FAILURE;
    };
    let catalog_id = format_uuid(&session.state().catalog_id);
    let origin = resolve_broker_origin(broker.as_deref(), env);
    let Ok(client) = BrokerClient::new(&origin) else {
        let _ = writeln!(err, "envs: invalid broker origin");
        return ExitCode::from(2);
    };

    let mut qs = form_urlencoded::Serializer::new(String::new());
    if let Some(ref rid) = repo_id {
        qs.append_pair("repo_id", rid);
    }
    if let Some(days) = unused_days {
        qs.append_pair("unused_days", &days.to_string());
    }
    if let Some(ref since) = unused_since {
        qs.append_pair("unused_since", since);
    }
    let query = qs.finish();
    let path = format!("/v1/catalogs/{catalog_id}/usage");
    match client.request_signed(identity.identity(), "GET", &path, &query, &catalog_id, &[]) {
        Ok(reply) if (200..300).contains(&reply.status) => {
            if json_mode {
                let _ = out.write_all(&reply.body);
                if !reply.body.ends_with(b"\n") {
                    let _ = writeln!(out);
                }
            } else if let Ok(val) = serde_json::from_slice::<Value>(&reply.body)
                && let Ok(pretty) = serde_json::to_string_pretty(&val)
            {
                let _ = writeln!(out, "{pretty}");
            }
            ExitCode::SUCCESS
        }
        Ok(reply) => {
            let (code, msg, _) = reply.parse_error();
            let _ = writeln!(err, "envs: broker error ({}, {code}): {msg}", reply.status);
            ExitCode::FAILURE
        }
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
pub fn run_rotation_status(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut common = CommonOpts::default();
    let mut broker: Option<String> = None;
    let mut repo_id: Option<String> = None;
    let mut policy_id: Option<String> = None;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match consume_common_flag(&arg, &mut args, &mut common) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(m) => {
                let _ = writeln!(err, "envs: {m}");
                return ExitCode::from(2);
            }
        }
        match arg.as_str() {
            "-h" | "--help" | "help" => {
                let _ = write!(out, "{ROTATION_CMD_USAGE}");
                return ExitCode::SUCCESS;
            }
            "--broker" => match next_flag(&mut args, "--broker") {
                Ok(v) => broker = Some(v),
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--repo-id" => match next_flag(&mut args, "--repo-id") {
                Ok(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                    repo_id = Some(v);
                }
                Ok(_) => {
                    let _ = writeln!(err, "envs: --repo-id must be numeric");
                    return ExitCode::from(2);
                }
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--policy-id" => match next_flag(&mut args, "--policy-id") {
                Ok(v) if parse_uuidv7_strict(&v).is_ok() => policy_id = Some(v),
                Ok(_) => {
                    let _ = writeln!(err, "envs: --policy-id must be canonical UUIDv7");
                    return ExitCode::from(2);
                }
                Err(m) => {
                    let _ = writeln!(err, "envs: {m}");
                    return ExitCode::from(2);
                }
            },
            "--json" => json_mode = true,
            other => {
                let _ = writeln!(err, "envs: unknown option {}", other.escape_debug());
                return ExitCode::from(2);
            }
        }
    }

    let Ok(profile) = load_optional_profile(env, err) else {
        return ExitCode::FAILURE;
    };
    let cat_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let Ok(session) = open_session(&cat_path, env, err) else {
        return ExitCode::FAILURE;
    };
    let Ok(identity) = unlock_resolved_identity(&common, env, &profile, input, err) else {
        return ExitCode::FAILURE;
    };
    let catalog_id = format_uuid(&session.state().catalog_id);
    let origin = resolve_broker_origin(broker.as_deref(), env);
    let Ok(client) = BrokerClient::new(&origin) else {
        let _ = writeln!(err, "envs: invalid broker origin");
        return ExitCode::from(2);
    };

    let mut qs = form_urlencoded::Serializer::new(String::new());
    if let Some(ref rid) = repo_id {
        qs.append_pair("repo_id", rid);
    }
    let query = qs.finish();
    let path = format!("/v1/catalogs/{catalog_id}/usage");
    let reply =
        match client.request_signed(identity.identity(), "GET", &path, &query, &catalog_id, &[]) {
            Ok(r) if (200..300).contains(&r.status) => r,
            Ok(reply) => {
                let (code, msg, _) = reply.parse_error();
                let _ = writeln!(err, "envs: broker error ({}, {code}): {msg}", reply.status);
                return ExitCode::FAILURE;
            }
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::FAILURE;
            }
        };
    let Ok(usage) = serde_json::from_slice::<UsageReportResp>(&reply.body) else {
        let _ = writeln!(err, "envs: malformed /usage response JSON");
        return ExitCode::FAILURE;
    };

    let Ok(keys) = session
        .keys(Unlock::Identity(identity.identity()))
        .map_err(|e| report_read_error(err, &e))
    else {
        return ExitCode::FAILURE;
    };

    let mut set_versions_cache: BTreeMap<String, Option<BTreeMap<String, u64>>> = BTreeMap::new();
    let state = session.state();
    for set in state.sets.values() {
        let set_uuid = format_uuid(&set.id);
        let versions_opt = if keys.dek(&set.id, set.epoch()).is_ok() {
            let mut versions = BTreeMap::new();
            for secret in state.secrets.values() {
                if secret.set_id != set.id || !secret.is_live() {
                    continue;
                }
                let Ok(alias_map) = aliases(state, &keys, secret) else {
                    continue;
                };
                let Some(ver_num) = alias_map
                    .get("current")
                    .copied()
                    .or_else(|| secret.versions.last().map(|v| v.number))
                else {
                    continue;
                };
                let Some(ver_rec) = secret.version(ver_num) else {
                    continue;
                };
                if ver_rec.state != State::Enabled {
                    continue;
                }
                if let Ok(mut payload) =
                    open_version(state, session.catalog(), &keys, secret, ver_num)
                {
                    payload.value.zeroize();
                    versions.insert(payload.name, ver_num);
                }
            }
            Some(versions)
        } else {
            None
        };
        set_versions_cache.insert(set_uuid, versions_opt);
    }

    let mut summary = RotationSummaryReport {
        policies_checked: 0,
        up_to_date_keys: 0,
        stale_keys: 0,
        never_issued_keys: 0,
        missing_keys: 0,
        unknown_keys: 0,
        unknown_issued_keys: 0,
    };
    let mut policies = Vec::new();
    for pol in usage.policies {
        if let Some(ref pid) = policy_id
            && &pol.policy_id != pid
        {
            continue;
        }
        summary.policies_checked += 1;
        let current_opt = set_versions_cache.get(&pol.set_id).and_then(|v| v.as_ref());
        let mut key_reports = Vec::with_capacity(pol.allowed_keys.len());
        for key_name in &pol.allowed_keys {
            let current_ver = current_opt.and_then(|m| m.get(key_name).copied());
            let issued_ver = pol
                .last_secret_versions
                .as_ref()
                .and_then(|m| m.get(key_name).copied());
            let status = if current_opt.is_none() {
                summary.unknown_keys += 1;
                "unknown_current_version"
            } else if current_ver.is_none() {
                summary.missing_keys += 1;
                "missing_in_set"
            } else if pol.last_allow_at.is_none() {
                summary.never_issued_keys += 1;
                "never_issued"
            } else if issued_ver.is_none() {
                summary.unknown_issued_keys += 1;
                "unknown_issued_version"
            } else if issued_ver < current_ver {
                summary.stale_keys += 1;
                "stale"
            } else {
                summary.up_to_date_keys += 1;
                "up_to_date"
            };
            key_reports.push(RotationKeyReport {
                key_name: key_name.clone(),
                current_version: current_ver,
                last_issued_version: issued_ver,
                status,
            });
        }
        policies.push(RotationPolicyReport {
            policy_id: pol.policy_id,
            policy_key: pol.policy_key,
            policy_version: pol.policy_version,
            repository_id: pol.repository_id,
            set_id: pol.set_id,
            set_name: pol.set_name,
            last_allow_at: pol.last_allow_at,
            last_allow_run_id: pol.last_allow_run_id,
            last_catalog_head_seq: pol.last_catalog_head_seq,
            keys: key_reports,
        });
    }

    let report = RotationStatusReport {
        schema_version: ROTATION_STATUS_SCHEMA,
        catalog_id,
        catalog_head_seq: state.head_seq(),
        summary,
        policies,
    };
    let encoded = if json_mode {
        serde_json::to_string(&report)
    } else {
        serde_json::to_string_pretty(&report)
    };
    match encoded {
        Ok(text) => {
            let _ = writeln!(out, "{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(err, "envs: failed encoding rotation status: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, DirBuilder};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use envs_crypto::hex::lower as hex_lower;
    use envs_crypto::identity::Identity;
    use envs_store::{PutOptions, TrustStore};
    use serde_json::{Value, json};

    use super::*;
    use crate::args;

    fn run_cli(env: &Env, argv: &[&str]) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut empty = std::io::empty();
        let code = args::run(
            argv.iter().map(|s| (*s).to_owned()),
            env,
            &mut empty,
            &mut out,
            &mut err,
        );
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    fn temp_root(tag: &str) -> PathBuf {
        let rnd: [u8; 6] = random::bytes().unwrap();
        let p = std::env::temp_dir().join(format!("envs-p1-approval-{tag}-{}", hex_lower(&rnd)));
        let mut db = DirBuilder::new();
        db.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(&p).unwrap();
        p
    }

    #[derive(Default)]
    struct MockServerState {
        captured_audit_query: String,
        captured_usage_query: String,
        prepare_calls: usize,
        put_calls: usize,
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn p1_approval_bundle_audit_usage_and_rotation_status_e2e() {
        let root = temp_root("e2e");
        let cat_path = root.join("catalog.sqlite");
        let state_dir = root.join("state");
        let mut sdb = DirBuilder::new();
        sdb.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            sdb.mode(0o700);
        }
        sdb.create(&state_dir).unwrap();

        let owner = Identity::generate().unwrap();
        let non_owner = Identity::generate().unwrap();
        let owner_path = root.join("owner.key");
        let non_owner_path = root.join("other.key");
        let owner_file = envs_crypto::identity_file::encode_plain(&owner);
        let other_file = envs_crypto::identity_file::encode_plain(&non_owner);
        envs_crypto::identity_file::save(&owner_path, &owner_file, true).unwrap();
        envs_crypto::identity_file::save(&non_owner_path, &other_file, true).unwrap();

        let trust = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut session = Session::create(&cat_path, &owner, "root", trust).unwrap();
        let _set_id = session.set_create(&owner, "ci-prod", &[]).unwrap();
        let set_uuid = format_uuid(&session.state().set_by_name("ci-prod").unwrap().id);
        let _writer_fp = session
            .identity_add(
                &owner,
                &non_owner.x25519_public(),
                &non_owner.ed25519_public(),
                Role::Writer,
                "writer",
            )
            .unwrap();
        let synth_val = "SENTINEL_P1_SECRET_NEVER_PRINT";
        session
            .version_put(
                &owner,
                "ci-prod",
                "API_KEY",
                synth_val.as_bytes(),
                &PutOptions::default(),
            )
            .unwrap();
        session
            .version_put(
                &owner,
                "ci-prod",
                "API_KEY",
                b"SENTINEL_P1_SECRET_V2_NEVER_PRINT",
                &PutOptions::default(),
            )
            .unwrap();
        let catalog_id = format_uuid(&session.state().catalog_id);
        let head_seq_before_hub = session.state().head_seq();
        drop(session);

        let srv_state = Arc::new(Mutex::new(MockServerState::default()));
        let srv_ref = Arc::clone(&srv_state);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let cat_id_srv = catalog_id.clone();
        let set_uuid_srv = set_uuid.clone();

        thread::spawn(move || {
            while !stop_ref.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let target = parts.next().unwrap_or("/");
                        let mut content_len = 0usize;
                        loop {
                            let mut h = String::new();
                            if reader.read_line(&mut h).unwrap_or(0) == 0
                                || h == "\r\n"
                                || h == "\n"
                            {
                                break;
                            }
                            if let Some((k, v)) = h.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; content_len];
                        if content_len > 0 {
                            let _ = reader.read_exact(&mut body);
                        }
                        let (path, query) = target.split_once('?').unwrap_or((target, ""));
                        let (status, resp_json) = if method == "GET"
                            && path == format!("/v1/catalogs/{cat_id_srv}/policies")
                        {
                            (200, json!({ "policies": [], "tombstones": [] }))
                        } else if method == "GET"
                            && path == format!("/v1/catalogs/{cat_id_srv}/prepared-readers")
                        {
                            (200, json!({ "prepared_readers": [] }))
                        } else if method == "GET"
                            && path == format!("/v1/catalogs/{cat_id_srv}/audit")
                        {
                            srv_ref.lock().unwrap().captured_audit_query = query.to_owned();
                            (
                                200,
                                json!({
                                    "events": [{
                                        "seq": 1,
                                        "event_id": "ev-1",
                                        "timestamp": "2026-12-22T01:00:00Z",
                                        "catalog_id": cat_id_srv,
                                        "policy_id": "01950000-0000-7000-8000-000000000001",
                                        "policy_version": 1,
                                        "challenge_id": "ch-1",
                                        "run_id": "12345",
                                        "run_attempt": "1",
                                        "repository_id": "1495618857",
                                        "job_workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                                        "workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                                        "git_ref": "refs/heads/main",
                                        "result": "allow",
                                        "reason_code": "ok",
                                        "key_count": 1,
                                        "catalog_head_seq": 3,
                                        "secret_versions": { "API_KEY": 1 }
                                    }]
                                }),
                            )
                        } else if method == "GET"
                            && path == format!("/v1/catalogs/{cat_id_srv}/usage")
                        {
                            srv_ref.lock().unwrap().captured_usage_query = query.to_owned();
                            (
                                200,
                                json!({
                                    "catalog_id": cat_id_srv,
                                    "generated_at": "2026-12-22T02:00:00Z",
                                    "unused_since": "2026-11-22T02:00:00Z",
                                    "summary": {
                                        "total_policies": 1,
                                        "active_used_policies": 1,
                                        "unused_policies": 0,
                                        "never_issued_policies": 0,
                                        "total_allow_exchanges": 3,
                                        "total_denied_exchanges": 0
                                    },
                                    "policies": [{
                                        "policy_id": "01950000-0000-7000-8000-000000000001",
                                        "binding_id": "prod-deploy",
                                        "policy_key": format!("{cat_id_srv}:92999679:1495618857:prod-deploy:ci-prod"),
                                        "policy_version": 1,
                                        "set_id": set_uuid_srv,
                                        "set_name": "ci-prod",
                                        "repository_owner_id": "92999679",
                                        "repository_id": "1495618857",
                                        "job_workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                                        "allowed_keys": ["API_KEY", "MISSING_KEY"],
                                        "allow_count": 3,
                                        "deny_count": 0,
                                        "expired_count": 0,
                                        "revoked_count": 0,
                                        "last_allow_at": "2026-12-22T01:00:00Z",
                                        "last_allow_run_id": "12345",
                                        "last_allow_policy_version": 1,
                                        "last_catalog_head_seq": 3,
                                        "last_secret_versions": { "API_KEY": 1 },
                                        "unused": false
                                    }],
                                    "by_repository": []
                                }),
                            )
                        } else if method == "POST"
                            && path == format!("/v1/catalogs/{cat_id_srv}/policies/prepare")
                        {
                            srv_ref.lock().unwrap().prepare_calls += 1;
                            (200, json!({}))
                        } else if method == "PUT"
                            && path.starts_with(&format!("/v1/catalogs/{cat_id_srv}/policies/"))
                        {
                            srv_ref.lock().unwrap().put_calls += 1;
                            (200, json!({}))
                        } else {
                            (404, json!({ "error": "not_found", "message": "not found" }))
                        };
                        let body_bytes = serde_json::to_vec(&resp_json).unwrap();
                        let header = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body_bytes.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body_bytes);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let env = Env {
            kek: crate::args::Kek::Unset,
            terminal: None,
            state_dir: crate::state::StateDir::Found(state_dir.clone()),
            keychain: None,
            catalog: Some(cat_path.display().to_string()),
            identity: Some(owner_path.display().to_string()),
            hub_bearer_token: crate::args::BearerTokenEnv::Unset,
            actions_id_token_request_url: None,
            actions_id_token_request_token: crate::args::BearerTokenEnv::Unset,
            broker_origin: Some(origin.clone()),
        };

        let manifest_path = root.join("manifest.json");
        let manifest_val = json!({
            "schema_version": "envs.broker.policy-manifest.v1",
            "catalog_id": catalog_id,
            "policies": [{
                "binding_id": "prod-deploy",
                "state": "present",
                "expected_policy_version": 0,
                "owner_id": "92999679",
                "repo_id": "1495618857",
                "workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                "job_workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                "git_ref": "refs/heads/main",
                "event_name": "workflow_dispatch",
                "environment": null,
                "runner_environment": "self-hosted",
                "set_name": "ci-prod",
                "allowed_keys": ["API_KEY"]
            }]
        });
        fs::write(&manifest_path, serde_json::to_vec(&manifest_val).unwrap()).unwrap();

        let req_path = root.join("approval-req.json");
        let bundle_path = root.join("approval-bundle.json");
        let m_str = manifest_path.display().to_string();
        let req_str = req_path.display().to_string();
        let bun_str = bundle_path.display().to_string();

        // 1. Conflicted plan refuses --out-approval-request
        let conflict_manifest = root.join("conflict.json");
        fs::write(
            &conflict_manifest,
            serde_json::to_vec(&json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": catalog_id,
                "policies": [{
                    "binding_id": "prod-deploy",
                    "state": "present",
                    "expected_policy_version": 3,
                    "owner_id": "92999679",
                    "repo_id": "1495618857",
                    "workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                    "job_workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                    "git_ref": "refs/heads/main",
                    "event_name": "workflow_dispatch",
                    "environment": null,
                    "runner_environment": "self-hosted",
                    "set_name": "ci-prod",
                    "allowed_keys": ["API_KEY"]
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let c_str = conflict_manifest.display().to_string();
        let (code, _, _) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "plan",
                "--file",
                &c_str,
                "--out-approval-request",
                &req_str,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            !req_path.exists(),
            "conflicted plan must not emit request file"
        );

        // 2. Clean plan emits approval-request; non-owner cannot sign; Owner signs & verifies
        let (code, plan_out, plan_err) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "plan",
                "--file",
                &m_str,
                "--out-approval-request",
                &req_str,
                "--ttl-seconds",
                "900",
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={plan_err} out={plan_out}");
        assert!(req_path.exists());

        let writer_env = Env {
            kek: crate::args::Kek::Unset,
            terminal: None,
            state_dir: crate::state::StateDir::Found(state_dir.clone()),
            keychain: None,
            catalog: Some(cat_path.display().to_string()),
            identity: Some(non_owner_path.display().to_string()),
            hub_bearer_token: crate::args::BearerTokenEnv::Unset,
            actions_id_token_request_url: None,
            actions_id_token_request_token: crate::args::BearerTokenEnv::Unset,
            broker_origin: Some(origin.clone()),
        };
        let (code, _, _) = run_cli(
            &writer_env,
            &[
                "broker", "approval", "sign", "--in", &req_str, "--out", &bun_str,
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);

        let (code, sign_out, sign_err) = run_cli(
            &env,
            &[
                "broker", "approval", "sign", "--in", &req_str, "--out", &bun_str, "--json",
            ],
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={sign_err} out={sign_out}");

        let (code, ver_out, ver_err) = run_cli(
            &env,
            &[
                "broker", "approval", "verify", "--in", &bun_str, "--file", &m_str, "--json",
            ],
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={ver_err} out={ver_out}");
        assert_eq!(
            serde_json::from_str::<Value>(&ver_out).unwrap()["valid"],
            true
        );

        // 3. Tampered manifest fails verify & apply with ZERO writes
        let tampered_manifest = root.join("tampered.json");
        fs::write(
            &tampered_manifest,
            serde_json::to_vec(&json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": catalog_id,
                "policies": [{
                    "binding_id": "prod-deploy",
                    "state": "present",
                    "expected_policy_version": 0,
                    "owner_id": "92999679",
                    "repo_id": "1495618857",
                    "workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                    "job_workflow_ref": "modootoday/hub/.github/workflows/deploy.yml@refs/heads/main",
                    "git_ref": "refs/heads/main",
                    "event_name": "workflow_dispatch",
                    "environment": null,
                    "runner_environment": "self-hosted",
                    "set_name": "ci-prod",
                    "allowed_keys": ["API_KEY", "EXTRA_KEY"]
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let t_str = tampered_manifest.display().to_string();
        let (code, apply_tampered, _) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "apply",
                "--file",
                &t_str,
                "--approval-bundle",
                &bun_str,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(apply_tampered.contains("approval_manifest_mismatch"));
        assert_eq!(srv_state.lock().unwrap().prepare_calls, 0);

        // 4. Tampered signature, expired bundle, and catalog drift all fail closed
        let orig_bundle: ApprovalBundle =
            serde_json::from_slice(&fs::read(&bundle_path).unwrap()).unwrap();
        let bad_sig_path = root.join("bad-sig.json");
        let mut bad_sig_bundle = orig_bundle.clone();
        bad_sig_bundle.signature_hex = "00".repeat(64);
        fs::write(&bad_sig_path, serde_json::to_vec(&bad_sig_bundle).unwrap()).unwrap();
        let (code, bad_sig_out, _) = run_cli(
            &env,
            &[
                "broker",
                "approval",
                "verify",
                "--in",
                &bad_sig_path.display().to_string(),
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(bad_sig_out.contains("approval_signature_invalid"));

        let expired_req = ApprovalRequest {
            expires_at: "2020-01-01T00:00:00Z".to_owned(),
            ..orig_bundle.request.clone()
        };
        let expired_msg = approval_signing_input(&expired_req).unwrap();
        let expired_sig = hex_lower(&owner.sign(&expired_msg));
        let expired_bundle = ApprovalBundle {
            request: expired_req,
            signature_hex: expired_sig,
            ..orig_bundle.clone()
        };
        let exp_path = root.join("expired-bundle.json");
        fs::write(&exp_path, serde_json::to_vec(&expired_bundle).unwrap()).unwrap();
        let (code, exp_out, _) = run_cli(
            &env,
            &[
                "broker",
                "approval",
                "verify",
                "--in",
                &exp_path.display().to_string(),
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(exp_out.contains("approval_expired"));

        // Catalog drift detected if head_seq differs on apply
        let trust2 = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut s2 = Session::open(&cat_path, trust2, None).unwrap();
        s2.set_create(&owner, "extra-set", &[]).unwrap();
        assert!(s2.state().head_seq() > head_seq_before_hub);
        drop(s2);
        let (code, drift_out, _) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "apply",
                "--file",
                &m_str,
                "--approval-bundle",
                &bun_str,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(drift_out.contains("approval_catalog_drifted"));

        // Replay journal blocks re-use of consumed approval request/nonce
        let verified = VerifiedApproval {
            approval_request_id: orig_bundle.request.approval_request_id.clone(),
            owner_fingerprint: orig_bundle.owner_fingerprint.clone(),
            nonce: orig_bundle.nonce.clone(),
            plan_hash: orig_bundle.request.plan_hash.clone(),
        };
        consume_verified_approval(&state_dir, &catalog_id, &verified, now_utc_ms().unwrap())
            .unwrap();
        let dup_consume =
            consume_verified_approval(&state_dir, &catalog_id, &verified, now_utc_ms().unwrap());
        assert_eq!(dup_consume.unwrap_err().0, "approval_replayed");
        let (code, replay_out, _) = run_cli(
            &env,
            &["broker", "approval", "verify", "--in", &bun_str, "--json"],
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(replay_out.contains("approval_replayed"));

        // 5. Filtered audit query, usage report, and rotation-status (zero secrets!)
        let (code, audit_out, audit_err) = run_cli(
            &env,
            &[
                "broker",
                "audit",
                "--repo-id",
                "1495618857",
                "--policy-id",
                "01950000-0000-7000-8000-000000000001",
                "--policy-version",
                "1",
                "--run-id",
                "12345",
                "--result",
                "allow",
                "--since",
                "2026-12-22T00:00:00Z",
                "--limit",
                "25",
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={audit_err}");
        let audit_q = srv_state.lock().unwrap().captured_audit_query.clone();
        assert!(audit_q.contains("repo_id=1495618857"), "q={audit_q}");
        assert!(audit_q.contains("result=allow"), "q={audit_q}");
        assert!(audit_q.contains("limit=25"), "q={audit_q}");
        assert!(!audit_out.contains(synth_val));

        let (code, usage_out, usage_err) = run_cli(
            &env,
            &[
                "broker",
                "usage",
                "--repo-id",
                "1495618857",
                "--unused-days",
                "14",
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={usage_err}");
        assert_eq!(
            srv_state.lock().unwrap().captured_usage_query,
            "repo_id=1495618857&unused_days=14"
        );
        assert!(!usage_out.contains(synth_val));

        let (code, rot_out, rot_err) = run_cli(
            &env,
            &[
                "broker",
                "rotation-status",
                "--repo-id",
                "1495618857",
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={rot_err}");
        assert!(!rot_out.contains(synth_val));
        assert!(!rot_out.contains("SENTINEL_P1_SECRET_V2_NEVER_PRINT"));
        let rot_json: Value = serde_json::from_str(&rot_out).unwrap();
        assert_eq!(rot_json["schema_version"], ROTATION_STATUS_SCHEMA);
        assert_eq!(rot_json["summary"]["stale_keys"], 1);
        assert_eq!(rot_json["summary"]["missing_keys"], 1);
        assert_eq!(rot_json["summary"]["never_issued_keys"], 0);
        assert_eq!(rot_json["summary"]["unknown_keys"], 0);
        assert_eq!(rot_json["summary"]["unknown_issued_keys"], 0);
        assert_eq!(rot_json["policies"][0]["keys"][0]["status"], "stale");
        assert_eq!(rot_json["policies"][0]["keys"][0]["current_version"], 2);
        assert_eq!(rot_json["policies"][0]["keys"][0]["last_issued_version"], 1);
        assert_eq!(
            rot_json["policies"][0]["keys"][1]["status"],
            "missing_in_set"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rotation_status_distinguishes_never_issued_and_unknown_issued_version() {
        let root = temp_root("rot_distinguish");
        let cat_path = root.join("catalog.sqlite");
        let state_dir = root.join("state");
        let mut sdb = DirBuilder::new();
        sdb.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            sdb.mode(0o700);
        }
        sdb.create(&state_dir).unwrap();

        let owner = Identity::generate().unwrap();
        let owner_path = root.join("owner.key");
        let owner_file = envs_crypto::identity_file::encode_plain(&owner);
        envs_crypto::identity_file::save(&owner_path, &owner_file, true).unwrap();

        let trust = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut session = Session::create(&cat_path, &owner, "root", trust).unwrap();
        session.set_create(&owner, "scan-set", &[]).unwrap();
        session.set_create(&owner, "promo-set", &[]).unwrap();
        session.set_create(&owner, "unreadable-set", &[]).unwrap();
        let set_scan_uuid = format_uuid(&session.state().set_by_name("scan-set").unwrap().id);
        let set_promo_uuid = format_uuid(&session.state().set_by_name("promo-set").unwrap().id);
        let set_unreadable_uuid =
            format_uuid(&session.state().set_by_name("unreadable-set").unwrap().id);
        session
            .version_put(
                &owner,
                "scan-set",
                "SCAN_KEY",
                b"SYNTH_SCAN_VAL",
                &PutOptions::default(),
            )
            .unwrap();
        session
            .version_put(
                &owner,
                "promo-set",
                "PROMO_KEY",
                b"SYNTH_PROMO_VAL",
                &PutOptions::default(),
            )
            .unwrap();
        session
            .version_put(
                &owner,
                "promo-set",
                "PROMO_EXTRA",
                b"SYNTH_PROMO_EXTRA",
                &PutOptions::default(),
            )
            .unwrap();
        // Grant a separate writer identity without giving it access to `unreadable-set`.
        let partial_admin = Identity::generate().unwrap();
        let partial_admin_path = root.join("partial_owner.key");
        let partial_file = envs_crypto::identity_file::encode_plain(&partial_admin);
        envs_crypto::identity_file::save(&partial_admin_path, &partial_file, true).unwrap();
        let partial_fp = session
            .identity_add(
                &owner,
                &partial_admin.x25519_public(),
                &partial_admin.ed25519_public(),
                Role::Writer,
                "partial-writer",
            )
            .unwrap();
        session.set_grant(&owner, "scan-set", &partial_fp).unwrap();
        session.set_grant(&owner, "promo-set", &partial_fp).unwrap();

        let catalog_id = format_uuid(&session.state().catalog_id);
        drop(session);

        let scenario = Arc::new(Mutex::new(Value::Null));
        let scenario_srv = Arc::clone(&scenario);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());

        thread::spawn(move || {
            while !stop_ref.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        loop {
                            let mut h = String::new();
                            if reader.read_line(&mut h).unwrap_or(0) == 0
                                || h == "\r\n"
                                || h == "\n"
                            {
                                break;
                            }
                        }
                        let body_bytes =
                            serde_json::to_vec(&*scenario_srv.lock().unwrap()).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body_bytes.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body_bytes);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        // 1. Exact Modoo Hub legacy case: 2 policies with last_allow_at present and last_secret_versions = null
        *scenario.lock().unwrap() = json!({
            "catalog_id": catalog_id,
            "generated_at": "2026-12-22T09:00:00Z",
            "unused_since": "2026-11-22T09:00:00Z",
            "summary": {
                "total_policies": 2,
                "active_used_policies": 2,
                "unused_policies": 0,
                "never_issued_policies": 0,
                "total_allow_exchanges": 9,
                "total_denied_exchanges": 0
            },
            "policies": [
                {
                    "policy_id": "01950000-0000-7000-8000-000000000101",
                    "binding_id": "ev08-scanner",
                    "policy_key": format!("{catalog_id}:92999679:1001:ev08-scanner:scan-set"),
                    "policy_version": 1,
                    "set_id": set_scan_uuid,
                    "set_name": "scan-set",
                    "repository_owner_id": "92999679",
                    "repository_id": "1001",
                    "job_workflow_ref": "modootoday/x.ws.github/.github/workflows/scan.yml@refs/heads/main",
                    "allowed_keys": ["SCAN_KEY"],
                    "allow_count": 8,
                    "deny_count": 0,
                    "expired_count": 0,
                    "revoked_count": 0,
                    "last_allow_at": "2026-12-22T02:00:00Z",
                    "last_allow_run_id": "50965955613",
                    "last_allow_policy_version": 1,
                    "last_catalog_head_seq": null,
                    "last_secret_versions": null,
                    "unused": false
                },
                {
                    "policy_id": "01950000-0000-7000-8000-000000000102",
                    "binding_id": "ev08-promotion",
                    "policy_key": format!("{catalog_id}:92999679:1002:ev08-promotion:promo-set"),
                    "policy_version": 1,
                    "set_id": set_promo_uuid,
                    "set_name": "promo-set",
                    "repository_owner_id": "92999679",
                    "repository_id": "1002",
                    "job_workflow_ref": "modootoday/x.module.promotion/.github/workflows/promo.yml@refs/heads/main",
                    "allowed_keys": ["PROMO_KEY"],
                    "allow_count": 1,
                    "deny_count": 0,
                    "expired_count": 0,
                    "revoked_count": 0,
                    "last_allow_at": "2026-12-22T01:30:00Z",
                    "last_allow_run_id": "50957966026",
                    "last_allow_policy_version": 1,
                    "last_catalog_head_seq": null,
                    "last_secret_versions": null,
                    "unused": false
                }
            ],
            "by_repository": []
        });

        let env = Env {
            kek: crate::args::Kek::Unset,
            terminal: None,
            state_dir: crate::state::StateDir::Found(state_dir.clone()),
            keychain: None,
            catalog: Some(cat_path.display().to_string()),
            identity: Some(partial_admin_path.display().to_string()),
            hub_bearer_token: crate::args::BearerTokenEnv::Unset,
            actions_id_token_request_url: None,
            actions_id_token_request_token: crate::args::BearerTokenEnv::Unset,
            broker_origin: Some(origin),
        };
        let (code, legacy_out, legacy_err) =
            run_cli(&env, &["broker", "rotation-status", "--json"]);
        assert_eq!(code, ExitCode::SUCCESS, "stderr={legacy_err}");
        let legacy_j: Value = serde_json::from_str(&legacy_out).unwrap();
        assert_eq!(legacy_j["schema_version"], ROTATION_STATUS_SCHEMA);
        assert_eq!(legacy_j["summary"]["policies_checked"], 2);
        assert_eq!(legacy_j["summary"]["unknown_issued_keys"], 2);
        assert_eq!(legacy_j["summary"]["never_issued_keys"], 0);
        assert_eq!(legacy_j["summary"]["unknown_keys"], 0);
        assert_eq!(
            legacy_j["policies"][0]["keys"][0]["status"],
            "unknown_issued_version"
        );
        assert_eq!(
            legacy_j["policies"][0]["keys"][0]["last_issued_version"],
            Value::Null
        );
        assert_eq!(
            legacy_j["policies"][1]["keys"][0]["status"],
            "unknown_issued_version"
        );

        // 2. Mixed: never_issued vs subset-omitted unknown_issued_version vs unknown_current_version
        *scenario.lock().unwrap() = json!({
            "catalog_id": catalog_id,
            "generated_at": "2026-12-22T09:00:00Z",
            "unused_since": "2026-11-22T09:00:00Z",
            "summary": {
                "total_policies": 3,
                "active_used_policies": 1,
                "unused_policies": 2,
                "never_issued_policies": 2,
                "total_allow_exchanges": 1,
                "total_denied_exchanges": 0
            },
            "policies": [
                {
                    "policy_id": "01950000-0000-7000-8000-000000000201",
                    "binding_id": "never-pol",
                    "policy_key": format!("{catalog_id}:92999679:1003:never-pol:scan-set"),
                    "policy_version": 1,
                    "set_id": set_scan_uuid,
                    "set_name": "scan-set",
                    "repository_owner_id": "92999679",
                    "repository_id": "1003",
                    "job_workflow_ref": "modootoday/a/.github/workflows/ci.yml@refs/heads/main",
                    "allowed_keys": ["SCAN_KEY"],
                    "allow_count": 0,
                    "deny_count": 0,
                    "expired_count": 0,
                    "revoked_count": 0,
                    "last_allow_at": null,
                    "last_allow_run_id": null,
                    "last_allow_policy_version": null,
                    "last_catalog_head_seq": null,
                    "last_secret_versions": null,
                    "unused": true
                },
                {
                    "policy_id": "01950000-0000-7000-8000-000000000202",
                    "binding_id": "subset-pol",
                    "policy_key": format!("{catalog_id}:92999679:1004:subset-pol:promo-set"),
                    "policy_version": 1,
                    "set_id": set_promo_uuid,
                    "set_name": "promo-set",
                    "repository_owner_id": "92999679",
                    "repository_id": "1004",
                    "job_workflow_ref": "modootoday/b/.github/workflows/ci.yml@refs/heads/main",
                    "allowed_keys": ["PROMO_KEY", "PROMO_EXTRA"],
                    "allow_count": 1,
                    "deny_count": 0,
                    "expired_count": 0,
                    "revoked_count": 0,
                    "last_allow_at": "2026-12-22T08:00:00Z",
                    "last_allow_run_id": "50970000000",
                    "last_allow_policy_version": 1,
                    "last_catalog_head_seq": 10,
                    "last_secret_versions": { "PROMO_KEY": 1 },
                    "unused": false
                },
                {
                    "policy_id": "01950000-0000-7000-8000-000000000203",
                    "binding_id": "unreadable-pol",
                    "policy_key": format!("{catalog_id}:92999679:1005:unreadable-pol:unreadable-set"),
                    "policy_version": 1,
                    "set_id": set_unreadable_uuid,
                    "set_name": "unreadable-set",
                    "repository_owner_id": "92999679",
                    "repository_id": "1005",
                    "job_workflow_ref": "modootoday/c/.github/workflows/ci.yml@refs/heads/main",
                    "allowed_keys": ["HIDDEN_KEY"],
                    "allow_count": 0,
                    "deny_count": 0,
                    "expired_count": 0,
                    "revoked_count": 0,
                    "last_allow_at": null,
                    "last_allow_run_id": null,
                    "last_allow_policy_version": null,
                    "last_catalog_head_seq": null,
                    "last_secret_versions": null,
                    "unused": true
                }
            ],
            "by_repository": []
        });

        let (code, mixed_out, mixed_err) = run_cli(&env, &["broker", "rotation-status", "--json"]);
        assert_eq!(code, ExitCode::SUCCESS, "stderr={mixed_err}");
        let mixed_j: Value = serde_json::from_str(&mixed_out).unwrap();
        assert_eq!(mixed_j["summary"]["policies_checked"], 3);
        assert_eq!(mixed_j["summary"]["up_to_date_keys"], 1);
        assert_eq!(mixed_j["summary"]["never_issued_keys"], 1);
        assert_eq!(mixed_j["summary"]["unknown_issued_keys"], 1);
        assert_eq!(mixed_j["summary"]["unknown_keys"], 1);
        assert_eq!(mixed_j["summary"]["missing_keys"], 0);
        assert_eq!(mixed_j["summary"]["stale_keys"], 0);

        stop.store(true, Ordering::Relaxed);
        let _ = fs::remove_dir_all(&root);
    }
}
