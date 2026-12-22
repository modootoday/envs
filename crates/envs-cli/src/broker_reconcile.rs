//! Declarative Broker policy reconciliation, idempotency journal, 3-way doctor,
//! and strict uncertain-response recovery (`broker-v1.1`, `adr:envs/20261221231637`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::form_urlencoded;

use envs_core::op::RoleChange;
use envs_core::rules::valid_set_name;
use envs_crypto::ctx::ctx;
use envs_crypto::hex::lower as hex_lower;
use envs_crypto::kdf::sha256;
use envs_crypto::random;
use envs_server::protocol::{decode_lower_hex_fixed as decode_hex_key, parse_uuidv7_strict};
use envs_store::ids::uuid_v7;
use envs_store::{RotateOptions, Session, TrustStore};

use crate::args::Env;
use crate::broker_client::{BrokerClient, resolve_broker_origin};
use crate::catalog::{
    CommonOpts, consume_common_flag, load_optional_profile, open_session, open_to_others,
    open_trust_store, resolve_catalog_path, same_regular_file, state_dir_path,
    unlock_resolved_identity,
};
use crate::hub_client::format_uuid;
use crate::hub_cmd::{HubSyncCheck, check_hub_sync, sync_catalog_to_hub};

const MANIFEST_SCHEMA: &str = "envs.broker.policy-manifest.v1";
const PLAN_SCHEMA: &str = "envs.broker.plan.v1";
const APPLY_SCHEMA: &str = "envs.broker.apply.v1";
const ADOPT_SCHEMA: &str = "envs.broker.adopt.v1";
const DOCTOR_SCHEMA: &str = "envs.broker.doctor.v1";
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_JOURNAL_BYTES: usize = 2 * 1024 * 1024;

pub const POLICY_PLAN_USAGE: &str = "\
Usage: envs broker policy plan --file <manifest> [--out-approval-request <path>] [--ttl-seconds <n>] [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker policy apply --file <manifest> [--plan-hash <sha256:...>] [--approval-bundle <path>] [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker policy adopt --file <manifest> (--policy-id <uuid> --binding-id <id> [--set <set>] | --adopt <binding_id>[:<set>]=<policy_uuid>...) [--dry-run] [--broker <url>] [--hub-origin <url>] [--json] [common]
       envs broker doctor [--file <manifest>] [--fix-orphans] [--broker <url>] [--hub-origin <url>] [--json] [common]\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesiredState {
    Present,
    Absent,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema_version: String,
    catalog_id: String,
    policies: Vec<RawPolicyEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyEntry {
    binding_id: String,
    state: DesiredState,
    expected_policy_version: u64,
    owner_id: String,
    repo_id: String,
    workflow_ref: String,
    job_workflow_ref: String,
    git_ref: String,
    event_name: String,
    #[serde(default)]
    environment: Option<String>,
    runner_environment: String,
    set_name: String,
    allowed_keys: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ValidatedPolicy {
    pub binding_id: String,
    pub policy_key: String,
    pub state: DesiredState,
    pub expected_policy_version: u64,
    pub owner_id: String,
    pub repo_id: String,
    pub workflow_ref: String,
    pub job_workflow_ref: String,
    pub git_ref: String,
    pub event_name: String,
    pub environment: Option<String>,
    pub runner_environment: String,
    pub set_name: String,
    pub allowed_keys: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ValidatedManifest {
    pub catalog_id: String,
    pub policies: Vec<ValidatedPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total: usize,
    pub add: usize,
    pub update: usize,
    pub revoke: usize,
    pub noop: usize,
    pub conflict: usize,
    pub uncertain: usize,
    pub failed: usize,
    pub orphan_readers: usize,
    pub unsynced_policies: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportItem {
    pub policy_key: String,
    pub policy_id: Option<String>,
    pub action: String,
    pub expected_policy_version: u64,
    pub actual_policy_version: Option<u64>,
    pub changed_fields: Vec<String>,
    pub broker_state: String,
    pub local_reader_state: String,
    pub hub_grant_state: String,
    pub result: String,
    pub error_code: Option<String>,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanReportItem {
    pub policy_id: String,
    pub policy_key: Option<String>,
    pub reader_fingerprint: String,
    pub set_name: Option<String>,
    pub broker_state: String,
    pub local_reader_state: String,
    pub hub_grant_state: String,
    pub result: String,
    pub error_code: Option<String>,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconcileReport {
    pub schema_version: &'static str,
    pub catalog_id: String,
    pub catalog_head_seq: u64,
    pub plan_hash: String,
    pub summary: ReportSummary,
    pub items: Vec<ReportItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undeclared_orphans: Option<Vec<OrphanReportItem>>,
}

#[derive(Debug, Clone, Deserialize)]
struct RemotePolicyView {
    policy_id: String,
    #[serde(default)]
    binding_id: Option<String>,
    #[serde(default)]
    policy_key: Option<String>,
    policy_version: u64,
    #[serde(default)]
    set_id: Option<String>,
    set_name: String,
    reader_fingerprint: String,
    repository_owner_id: String,
    repository_id: String,
    job_workflow_ref: String,
    workflow_ref: String,
    #[serde(rename = "ref")]
    git_ref: String,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    event_name: Option<String>,
    #[serde(default)]
    runner_environment: Option<String>,
    allowed_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteTombstoneView {
    policy_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RemotePoliciesListView {
    policies: Vec<RemotePolicyView>,
    #[serde(default)]
    tombstones: Vec<RemoteTombstoneView>,
}

#[derive(Debug, Clone, Deserialize)]
struct RemotePreparedReaderView {
    policy_id: String,
    #[serde(default)]
    policy_key: Option<String>,
    reader_fingerprint: String,
    used: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct RemotePreparedListView {
    prepared_readers: Vec<RemotePreparedReaderView>,
}

#[derive(Debug, Clone, Deserialize)]
struct PrepareRespView {
    policy_id: String,
    reader_fingerprint: String,
    reader_x25519_hex: String,
    reader_ed25519_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RequestLookupView {
    found: bool,
    #[serde(default)]
    status: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    policy_id: Option<String>,
    #[serde(default)]
    policy_version: Option<u64>,
    #[serde(default)]
    reader_fingerprint: Option<String>,
    #[serde(default)]
    request_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ReconcileJournal {
    entries: BTreeMap<String, JournalEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalEntry {
    commit_request_id: String,
    prepare_request_id: String,
    policy_id: String,
    policy_key: String,
    action: String,
    expected_policy_version: u64,
    request_hash: String,
    prepare_request_hash: String,
    set_name: String,
    reader_fingerprint: Option<String>,
    created_in_this_request: bool,
}

struct ReconcileCtx {
    catalog_id: String,
    session: Session,
    trust: TrustStore,
    identity: envs_crypto::provider::IdentityKey,
    client: BrokerClient,
    hub_origin: Option<String>,
    journal_path: PathBuf,
}

#[derive(Debug)]
struct BrokerSnapshot {
    policies_by_key: BTreeMap<String, RemotePolicyView>,
    policies_by_id: BTreeMap<String, RemotePolicyView>,
    tombstones: BTreeSet<String>,
    prepared_by_id: BTreeMap<String, RemotePreparedReaderView>,
}

#[derive(Debug, Clone)]
struct AdoptSpec {
    binding_id: String,
    set_name: Option<String>,
    policy_id: String,
}

struct AdoptOpts {
    common: CommonOpts,
    file: Option<String>,
    specs: Vec<AdoptSpec>,
    dry_run: bool,
    broker: Option<String>,
    hub_origin: Option<String>,
    json_mode: bool,
}

#[derive(Debug, Clone, Serialize)]
struct AdoptSummary {
    total: usize,
    planned: usize,
    adopted: usize,
    conflict: usize,
    failed: usize,
}

#[derive(Debug, Clone, Serialize)]
struct AdoptReportItem {
    binding_id: String,
    policy_key: String,
    policy_id: String,
    expected_policy_version: u64,
    actual_policy_version: Option<u64>,
    changed_fields: Vec<String>,
    broker_state: String,
    local_reader_state: String,
    hub_grant_state: String,
    reader_fingerprint: Option<String>,
    result: String,
    error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct AdoptReport {
    schema_version: &'static str,
    catalog_id: String,
    catalog_head_seq: u64,
    dry_run: bool,
    summary: AdoptSummary,
    items: Vec<AdoptReportItem>,
}

fn validate_adopt_policy_id(raw: &str, flag: &str) -> Result<String, String> {
    if raw != raw.to_ascii_lowercase() {
        return Err(format!("{flag} policy UUIDv7 must be lowercase"));
    }
    parse_uuidv7_strict(raw).map_err(|e| format!("{flag} invalid policy UUIDv7: {e}"))?;
    Ok(raw.to_owned())
}

fn parse_adopt_spec(raw: &str) -> Result<AdoptSpec, String> {
    let Some((lhs, pid_raw)) = raw.split_once('=') else {
        return Err("--adopt expects `<binding_id>[:<set_name>]=<policy_uuid>`".to_owned());
    };
    let policy_id = validate_adopt_policy_id(pid_raw.trim(), "--adopt")?;
    let (binding_id, set_name) = if let Some((bid, sname)) = lhs.split_once(':') {
        if sname.is_empty() || sname.contains(':') || !valid_set_name(sname) {
            return Err(format!(
                "--adopt invalid set_name `{}`",
                sname.escape_debug()
            ));
        }
        (bid.to_owned(), Some(sname.to_owned()))
    } else {
        (lhs.to_owned(), None)
    };
    validate_binding_id(&binding_id).map_err(|m| format!("--adopt binding_id: {m}"))?;
    Ok(AdoptSpec {
        binding_id,
        set_name,
        policy_id,
    })
}

fn parse_adopt_args(mut args: impl Iterator<Item = String>) -> Result<Option<AdoptOpts>, String> {
    let mut common = CommonOpts::default();
    let mut file: Option<String> = None;
    let mut single_policy_id: Option<String> = None;
    let mut single_binding_id: Option<String> = None;
    let mut single_set_name: Option<String> = None;
    let mut batch_specs: Vec<AdoptSpec> = Vec::new();
    let mut dry_run = false;
    let mut broker: Option<String> = None;
    let mut hub_origin: Option<String> = None;
    let mut json_mode = false;

    while let Some(arg) = args.next() {
        if matches!(arg.as_str(), "-h" | "--help" | "help") {
            return Ok(None);
        }
        if consume_common_flag(&arg, &mut args, &mut common)? {
            continue;
        }
        match arg.as_str() {
            "--file" => file = Some(next_flag_val(&mut args, "--file")?),
            "--policy-id" => {
                let raw = next_flag_val(&mut args, "--policy-id")?;
                single_policy_id = Some(validate_adopt_policy_id(&raw, "--policy-id")?);
            }
            "--binding-id" => {
                let raw = next_flag_val(&mut args, "--binding-id")?;
                validate_binding_id(&raw).map_err(|m| format!("--binding-id: {m}"))?;
                single_binding_id = Some(raw);
            }
            "--set" => {
                let raw = next_flag_val(&mut args, "--set")?;
                if raw.is_empty() || raw.contains(':') || !valid_set_name(&raw) {
                    return Err(format!("--set invalid set_name `{}`", raw.escape_debug()));
                }
                single_set_name = Some(raw);
            }
            "--adopt" => {
                let raw = next_flag_val(&mut args, "--adopt")?;
                batch_specs.push(parse_adopt_spec(&raw)?);
            }
            "--dry-run" => dry_run = true,
            "--broker" => broker = Some(next_flag_val(&mut args, "--broker")?),
            "--hub-origin" => hub_origin = Some(next_flag_val(&mut args, "--hub-origin")?),
            "--json" => json_mode = true,
            other => return Err(format!("unknown option {}", other.escape_debug())),
        }
    }

    if file.is_none() {
        return Err("missing required --file <manifest>".to_owned());
    }
    let has_single =
        single_policy_id.is_some() || single_binding_id.is_some() || single_set_name.is_some();
    if has_single && !batch_specs.is_empty() {
        return Err(
            "cannot combine `--adopt` with `--policy-id` / `--binding-id` / `--set`".to_owned(),
        );
    }
    let specs = if batch_specs.is_empty() {
        let pid = single_policy_id.ok_or("missing `--policy-id <uuid>` (or `--adopt ...`)")?;
        let bid = single_binding_id.ok_or("missing `--binding-id <id>` (or `--adopt ...`)")?;
        vec![AdoptSpec {
            binding_id: bid,
            set_name: single_set_name,
            policy_id: pid,
        }]
    } else {
        batch_specs
    };

    let mut seen_pids = BTreeSet::new();
    for spec in &specs {
        if !seen_pids.insert(spec.policy_id.clone()) {
            return Err(format!(
                "duplicate policy_id `{}` in adopt arguments",
                spec.policy_id
            ));
        }
    }

    Ok(Some(AdoptOpts {
        common,
        file,
        specs,
        dry_run,
        broker,
        hub_origin,
        json_mode,
    }))
}

fn match_adopt_targets<'a>(
    manifest: &'a ValidatedManifest,
    specs: &'a [AdoptSpec],
) -> Result<Vec<(&'a ValidatedPolicy, &'a str)>, String> {
    let mut out = Vec::with_capacity(specs.len());
    let mut seen_keys = BTreeSet::new();
    for spec in specs {
        let matched: Vec<&ValidatedPolicy> = manifest
            .policies
            .iter()
            .filter(|p| {
                p.binding_id == spec.binding_id
                    && spec.set_name.as_deref().is_none_or(|s| p.set_name == s)
            })
            .collect();
        let target = match matched.as_slice() {
            [] => {
                return Err(format!(
                    "manifest contains no policy matching binding_id `{}`{}",
                    spec.binding_id,
                    spec.set_name
                        .as_deref()
                        .map(|s| format!(" and set_name `{s}`"))
                        .unwrap_or_default()
                ));
            }
            [one] => *one,
            many => {
                return Err(format!(
                    "binding_id `{}` matched {} manifest entries; disambiguate with `--set <set>` or `--adopt {}:<set>=<policy_uuid>`",
                    spec.binding_id,
                    many.len(),
                    spec.binding_id
                ));
            }
        };
        if !seen_keys.insert(target.policy_key.clone()) {
            return Err(format!(
                "multiple adopt targets resolve to the same manifest policy_key `{}`",
                target.policy_key
            ));
        }
        out.push((target, spec.policy_id.as_str()));
    }
    Ok(out)
}

fn compute_adopt_request_hash(
    catalog_id: &str,
    policy_id: &str,
    set_id: &str,
    target: &ValidatedPolicy,
) -> String {
    let raw = serde_json::to_vec(&json!({
        "action": "adopt",
        "catalog_id": catalog_id,
        "policy_id": policy_id,
        "policy_key": target.policy_key,
        "binding_id": target.binding_id,
        "expected_policy_version": target.expected_policy_version,
        "set_id": set_id,
        "set_name": target.set_name,
        "owner_id": target.owner_id,
        "repo_id": target.repo_id,
        "workflow_ref": target.workflow_ref,
        "job_workflow_ref": target.job_workflow_ref,
        "git_ref": target.git_ref,
        "environment": target.environment,
        "event_name": target.event_name,
        "runner_environment": target.runner_environment,
        "allowed_keys": target.allowed_keys,
    }))
    .unwrap_or_default();
    let digest = sha256(&ctx("broker-v1.2-adopt", &[&raw]));
    format!("sha256:{}", hex_lower(&digest))
}

fn emit_adopt_report(
    report: &AdoptReport,
    json_mode: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), ()> {
    let encoded = if json_mode {
        serde_json::to_string(report)
    } else {
        serde_json::to_string_pretty(report)
    };
    match encoded {
        Ok(text) => {
            if writeln!(out, "{text}").is_err() {
                return Err(());
            }
            Ok(())
        }
        Err(e) => {
            let _ = writeln!(err, "envs: failed encoding broker adopt JSON report: {e}");
            Err(())
        }
    }
}

#[allow(clippy::too_many_lines)]
pub fn run_policy_adopt(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_adopt_args(args) {
        Ok(Some(p)) => p,
        Ok(None) => {
            let _ = write!(out, "{POLICY_PLAN_USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{POLICY_PLAN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let manifest = match read_and_validate_manifest(parsed.file.as_deref()) {
        Ok(m) => m,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let matched = match match_adopt_targets(&manifest, &parsed.specs) {
        Ok(m) => m,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_reconcile_ctx(
        &parsed.common,
        parsed.broker.as_deref(),
        parsed.hub_origin,
        &manifest.catalog_id,
        env,
        input,
        err,
    ) else {
        return ExitCode::FAILURE;
    };

    let snap = match fetch_broker_snapshot(&ctx) {
        Ok(s) => s,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let hub_check = check_hub_sync(
        &ctx.session,
        &ctx.trust,
        ctx.identity.identity(),
        ctx.hub_origin.as_deref(),
    );

    let mut items = Vec::with_capacity(matched.len());
    let mut set_ids_for_exec: Vec<Option<String>> = Vec::with_capacity(matched.len());

    for &(target, policy_id) in &matched {
        let local_set_id = ctx
            .session
            .state()
            .set_by_name(&target.set_name)
            .map(|s| format_uuid(&s.id));
        if target.state != DesiredState::Present {
            set_ids_for_exec.push(None);
            items.push(AdoptReportItem {
                binding_id: target.binding_id.clone(),
                policy_key: target.policy_key.clone(),
                policy_id: policy_id.to_owned(),
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: snap.policies_by_id.get(policy_id).map(|r| r.policy_version),
                changed_fields: Vec::new(),
                broker_state: if snap.policies_by_id.contains_key(policy_id) {
                    "active"
                } else {
                    "absent"
                }
                .to_owned(),
                local_reader_state: "absent".to_owned(),
                hub_grant_state: "absent".to_owned(),
                reader_fingerprint: None,
                result: "conflict".to_owned(),
                error_code: Some("invalid_adopt_state".to_owned()),
            });
            continue;
        }
        let Some(ref set_uuid) = local_set_id else {
            set_ids_for_exec.push(None);
            items.push(AdoptReportItem {
                binding_id: target.binding_id.clone(),
                policy_key: target.policy_key.clone(),
                policy_id: policy_id.to_owned(),
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: snap.policies_by_id.get(policy_id).map(|r| r.policy_version),
                changed_fields: vec!["set_name".to_owned()],
                broker_state: if snap.policies_by_id.contains_key(policy_id) {
                    "active"
                } else {
                    "absent"
                }
                .to_owned(),
                local_reader_state: "absent".to_owned(),
                hub_grant_state: "absent".to_owned(),
                reader_fingerprint: None,
                result: "conflict".to_owned(),
                error_code: Some("unknown_set".to_owned()),
            });
            continue;
        };

        let Some(rem) = snap.policies_by_id.get(policy_id) else {
            let tomb = snap.tombstones.contains(policy_id);
            set_ids_for_exec.push(None);
            items.push(AdoptReportItem {
                binding_id: target.binding_id.clone(),
                policy_key: target.policy_key.clone(),
                policy_id: policy_id.to_owned(),
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: None,
                changed_fields: Vec::new(),
                broker_state: if tomb { "tombstoned" } else { "absent" }.to_owned(),
                local_reader_state: "absent".to_owned(),
                hub_grant_state: "absent".to_owned(),
                reader_fingerprint: None,
                result: "conflict".to_owned(),
                error_code: Some(
                    if tomb {
                        "policy_tombstoned"
                    } else {
                        "policy_not_found"
                    }
                    .to_owned(),
                ),
            });
            continue;
        };

        let (local_state, hub_state) = hub_grant_state_for_reader(
            &ctx.session,
            &hub_check,
            Some(&rem.reader_fingerprint),
            &target.set_name,
        );

        let error_code = if rem.binding_id.is_some() || rem.policy_key.is_some() {
            Some("policy_already_adopted".to_owned())
        } else if snap.policies_by_key.contains_key(&target.policy_key) {
            Some("policy_key_conflict".to_owned())
        } else if target.expected_policy_version < 1
            || rem.policy_version != target.expected_policy_version
        {
            Some("version_conflict".to_owned())
        } else {
            None
        };
        if let Some(code) = error_code {
            set_ids_for_exec.push(None);
            items.push(AdoptReportItem {
                binding_id: target.binding_id.clone(),
                policy_key: target.policy_key.clone(),
                policy_id: policy_id.to_owned(),
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: Some(rem.policy_version),
                changed_fields: Vec::new(),
                broker_state: "active".to_owned(),
                local_reader_state: local_state,
                hub_grant_state: hub_state,
                reader_fingerprint: Some(rem.reader_fingerprint.clone()),
                result: "conflict".to_owned(),
                error_code: Some(code),
            });
            continue;
        }

        let mismatched = diff_policy_permission_fields(target, Some(set_uuid.as_str()), rem, false);
        if !mismatched.is_empty() {
            set_ids_for_exec.push(None);
            items.push(AdoptReportItem {
                binding_id: target.binding_id.clone(),
                policy_key: target.policy_key.clone(),
                policy_id: policy_id.to_owned(),
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: Some(rem.policy_version),
                changed_fields: mismatched,
                broker_state: "active".to_owned(),
                local_reader_state: local_state,
                hub_grant_state: hub_state,
                reader_fingerprint: Some(rem.reader_fingerprint.clone()),
                result: "conflict".to_owned(),
                error_code: Some("policy_mismatch".to_owned()),
            });
            continue;
        }

        if local_state != "granted" {
            set_ids_for_exec.push(None);
            items.push(AdoptReportItem {
                binding_id: target.binding_id.clone(),
                policy_key: target.policy_key.clone(),
                policy_id: policy_id.to_owned(),
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: Some(rem.policy_version),
                changed_fields: Vec::new(),
                broker_state: "active".to_owned(),
                local_reader_state: local_state,
                hub_grant_state: hub_state,
                reader_fingerprint: Some(rem.reader_fingerprint.clone()),
                result: "conflict".to_owned(),
                error_code: Some("reader_not_granted".to_owned()),
            });
            continue;
        }

        set_ids_for_exec.push(Some(set_uuid.clone()));
        items.push(AdoptReportItem {
            binding_id: target.binding_id.clone(),
            policy_key: target.policy_key.clone(),
            policy_id: policy_id.to_owned(),
            expected_policy_version: target.expected_policy_version,
            actual_policy_version: Some(rem.policy_version),
            changed_fields: Vec::new(),
            broker_state: "active".to_owned(),
            local_reader_state: local_state,
            hub_grant_state: hub_state,
            reader_fingerprint: Some(rem.reader_fingerprint.clone()),
            result: "planned".to_owned(),
            error_code: None,
        });
    }

    let pre_conflicts = items.iter().filter(|i| i.result == "conflict").count();
    if parsed.dry_run || pre_conflicts > 0 {
        let report = AdoptReport {
            schema_version: ADOPT_SCHEMA,
            catalog_id: ctx.catalog_id,
            catalog_head_seq: ctx.session.state().head_seq(),
            dry_run: parsed.dry_run,
            summary: AdoptSummary {
                total: items.len(),
                planned: items.iter().filter(|i| i.result == "planned").count(),
                adopted: 0,
                conflict: pre_conflicts,
                failed: 0,
            },
            items,
        };
        if emit_adopt_report(&report, parsed.json_mode, out, err).is_err() {
            return ExitCode::FAILURE;
        }
        return if parsed.dry_run && pre_conflicts == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let mut halted = false;
    for (idx, item) in items.iter_mut().enumerate() {
        if halted {
            "failed".clone_into(&mut item.result);
            item.error_code = Some("aborted_after_prior_failure".to_owned());
            continue;
        }
        let &(target, policy_id) = &matched[idx];
        let set_uuid = set_ids_for_exec[idx].as_deref().expect("checked above");
        let client_req_id = fresh_req_id("adopt");
        let req_hash = compute_adopt_request_hash(&ctx.catalog_id, policy_id, set_uuid, target);
        let adopt_path = format!("/v1/catalogs/{}/policies/{policy_id}/adopt", ctx.catalog_id);
        let body = json!({
            "binding_id": target.binding_id,
            "policy_key": target.policy_key,
            "client_request_id": client_req_id,
            "request_hash": req_hash,
            "expected_policy_version": target.expected_policy_version,
            "set_id": set_uuid,
            "set_name": target.set_name,
            "repository_owner_id": target.owner_id,
            "repository_id": target.repo_id,
            "job_workflow_ref": target.job_workflow_ref,
            "workflow_ref": target.workflow_ref,
            "ref": target.git_ref,
            "environment": target.environment,
            "event_name": target.event_name,
            "runner_environment": target.runner_environment,
            "allowed_keys": target.allowed_keys,
        });
        let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
        match ctx.client.request_signed(
            ctx.identity.identity(),
            "POST",
            &adopt_path,
            "",
            &ctx.catalog_id,
            &body_bytes,
        ) {
            Ok(reply) if (200..300).contains(&reply.status) => {
                match serde_json::from_slice::<RemotePolicyView>(&reply.body) {
                    Ok(adopted_view)
                        if adopted_view.policy_id == policy_id
                            && adopted_view.policy_version == target.expected_policy_version
                            && adopted_view.binding_id.as_deref()
                                == Some(target.binding_id.as_str())
                            && adopted_view.policy_key.as_deref()
                                == Some(target.policy_key.as_str())
                            && Some(adopted_view.reader_fingerprint.as_str())
                                == item.reader_fingerprint.as_deref() =>
                    {
                        item.actual_policy_version = Some(adopted_view.policy_version);
                        "adopted".clone_into(&mut item.result);
                    }
                    _ => {
                        "failed".clone_into(&mut item.result);
                        item.error_code = Some("unexpected_adopt_response".to_owned());
                        halted = true;
                    }
                }
            }
            Ok(reply) if (400..500).contains(&reply.status) => {
                let (code, _, _) = reply.parse_error();
                "conflict".clone_into(&mut item.result);
                item.error_code = Some(code);
                halted = true;
            }
            Ok(_) | Err(_) => {
                "failed".clone_into(&mut item.result);
                item.error_code = Some("broker_adopt_failed".to_owned());
                halted = true;
            }
        }
    }

    let summary = AdoptSummary {
        total: items.len(),
        planned: 0,
        adopted: items.iter().filter(|i| i.result == "adopted").count(),
        conflict: items.iter().filter(|i| i.result == "conflict").count(),
        failed: items.iter().filter(|i| i.result == "failed").count(),
    };
    let ok = summary.conflict == 0 && summary.failed == 0 && summary.adopted == summary.total;
    let report = AdoptReport {
        schema_version: ADOPT_SCHEMA,
        catalog_id: ctx.catalog_id,
        catalog_head_seq: ctx.session.state().head_seq(),
        dry_run: false,
        summary,
        items,
    };
    if emit_adopt_report(&report, parsed.json_mode, out, err).is_err() {
        return ExitCode::FAILURE;
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub fn run_policy_plan(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_plan_apply(args, false) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{POLICY_PLAN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let manifest = match read_and_validate_manifest(parsed.file.as_deref()) {
        Ok(m) => m,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let Ok(ctx) = open_reconcile_ctx(
        &parsed.common,
        parsed.broker.as_deref(),
        parsed.hub_origin,
        &manifest.catalog_id,
        env,
        input,
        err,
    ) else {
        return ExitCode::FAILURE;
    };

    let report = match compute_plan_report(&ctx, &manifest, PLAN_SCHEMA) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let has_issues =
        report.summary.conflict > 0 || report.summary.uncertain > 0 || report.summary.failed > 0;
    if let Some(ref req_out_path) = parsed.out_approval_request {
        if has_issues {
            let _ = emit_report(&report, parsed.json_mode, out, err);
            let _ = writeln!(
                err,
                "envs: refusing --out-approval-request while plan has conflicts, uncertain items, or failures"
            );
            return ExitCode::FAILURE;
        }
        let req = match crate::broker_approval::build_approval_request(
            &manifest,
            &report,
            parsed.ttl_seconds,
        ) {
            Ok(r) => r,
            Err(m) => {
                let _ = writeln!(err, "envs: {m}");
                return ExitCode::from(2);
            }
        };
        if let Err(m) =
            crate::broker_approval::write_private_json_file(Path::new(req_out_path), &req)
        {
            let _ = writeln!(err, "envs: {m}");
            return ExitCode::FAILURE;
        }
    }
    if emit_report(&report, parsed.json_mode, out, err).is_err() {
        return ExitCode::FAILURE;
    }
    if has_issues {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[allow(clippy::too_many_lines)]
pub fn run_policy_apply(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_plan_apply(args, true) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{POLICY_PLAN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let manifest = match read_and_validate_manifest(parsed.file.as_deref()) {
        Ok(m) => m,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let Ok(mut ctx) = open_reconcile_ctx(
        &parsed.common,
        parsed.broker.as_deref(),
        parsed.hub_origin,
        &manifest.catalog_id,
        env,
        input,
        err,
    ) else {
        return ExitCode::FAILURE;
    };

    // Pre-validate every referenced set exists locally before mutating anything.
    for item in &manifest.policies {
        if item.state == DesiredState::Present
            && ctx.session.state().set_by_name(&item.set_name).is_none()
        {
            let _ = writeln!(
                err,
                "envs: unknown set `{}` in local catalog",
                item.set_name.escape_debug()
            );
            return ExitCode::FAILURE;
        }
    }

    let verified_approval = if let Some(ref bundle_path) = parsed.approval_bundle {
        let Ok(state_dir) = state_dir_path(env, err) else {
            return ExitCode::FAILURE;
        };
        let Ok(now_ms) = envs_server::error::now_utc_ms() else {
            let _ = writeln!(err, "envs: failed reading UTC clock");
            return ExitCode::FAILURE;
        };
        match crate::broker_approval::verify_approval_bundle_file(
            Path::new(bundle_path),
            &ctx.session,
            state_dir,
            Some(&manifest),
            now_ms,
        ) {
            Ok((bundle, verified)) => {
                let pre_head = ctx.session.state().head_seq();
                if bundle.request.catalog_head_seq != pre_head {
                    let _ = writeln!(
                        out,
                        "{}",
                        json!({
                            "schema_version": APPLY_SCHEMA,
                            "catalog_id": ctx.catalog_id,
                            "result": "conflict",
                            "error_code": "approval_catalog_drifted",
                            "expected_head_seq": bundle.request.catalog_head_seq,
                            "current_head_seq": pre_head,
                        })
                    );
                    return ExitCode::FAILURE;
                }
                Some((state_dir, bundle, verified))
            }
            Err((code, msg)) => {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({
                        "schema_version": APPLY_SCHEMA,
                        "catalog_id": ctx.catalog_id,
                        "result": "conflict",
                        "error_code": code,
                        "message": msg,
                    })
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let mut plan = match compute_plan_report(&ctx, &manifest, APPLY_SCHEMA) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };

    if let Some((_, ref bundle, _)) = verified_approval
        && bundle.request.plan_hash != plan.plan_hash
    {
        for item in &mut plan.items {
            "conflict".clone_into(&mut item.result);
            item.error_code = Some("approval_plan_mismatch".to_owned());
            item.retryable = false;
        }
        plan.summary = summarize_items(&plan.items, None);
        let _ = emit_report(&plan, parsed.json_mode, out, err);
        return ExitCode::FAILURE;
    }

    if let Some(ref want_hash) = parsed.plan_hash
        && want_hash != &plan.plan_hash
    {
        for item in &mut plan.items {
            "conflict".clone_into(&mut item.result);
            item.error_code = Some("plan_hash_mismatch".to_owned());
            item.retryable = false;
        }
        plan.summary = summarize_items(&plan.items, None);
        let _ = emit_report(&plan, parsed.json_mode, out, err);
        return ExitCode::FAILURE;
    }

    if plan.summary.conflict > 0 || plan.summary.uncertain > 0 || plan.summary.failed > 0 {
        let _ = emit_report(&plan, parsed.json_mode, out, err);
        return ExitCode::FAILURE;
    }

    if let Some((state_dir, _, ref verified)) = verified_approval {
        let Ok(consume_now_ms) = envs_server::error::now_utc_ms() else {
            let _ = writeln!(err, "envs: failed reading UTC clock");
            return ExitCode::FAILURE;
        };
        if let Err((code, msg)) = crate::broker_approval::consume_verified_approval(
            state_dir,
            &ctx.catalog_id,
            verified,
            consume_now_ms,
        ) {
            let _ = writeln!(
                out,
                "{}",
                json!({
                    "schema_version": APPLY_SCHEMA,
                    "catalog_id": ctx.catalog_id,
                    "result": "conflict",
                    "error_code": code,
                    "message": msg,
                })
            );
            return ExitCode::FAILURE;
        }
    }

    let mut journal = match load_journal(&ctx.journal_path) {
        Ok(j) => j,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let mut results = Vec::with_capacity(manifest.policies.len());
    let mut halted = false;
    for (target, planned) in manifest.policies.iter().zip(plan.items) {
        if halted {
            let mut skipped = planned;
            "failed".clone_into(&mut skipped.result);
            skipped.error_code = Some("aborted_after_prior_failure".to_owned());
            skipped.retryable = true;
            results.push(skipped);
            continue;
        }
        let applied = execute_item(&mut ctx, &mut journal, target, planned);
        if matches!(
            applied.result.as_str(),
            "conflict" | "uncertain" | "compensation_failed" | "failed" | "compensated"
        ) {
            halted = true;
        }
        results.push(applied);
    }

    let final_report = ReconcileReport {
        schema_version: APPLY_SCHEMA,
        catalog_id: ctx.catalog_id.clone(),
        catalog_head_seq: ctx.session.state().head_seq(),
        plan_hash: plan.plan_hash,
        summary: summarize_items(&results, None),
        items: results,
        undeclared_orphans: None,
    };

    let ok = final_report.summary.conflict == 0
        && final_report.summary.uncertain == 0
        && final_report.summary.failed == 0
        && final_report.summary.unsynced_policies == 0
        && final_report.summary.orphan_readers == 0
        && !halted;

    if emit_report(&final_report, parsed.json_mode, out, err).is_err() {
        return ExitCode::FAILURE;
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub fn run_doctor(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_doctor(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{POLICY_PLAN_USAGE}");
            return ExitCode::from(2);
        }
    };
    let manifest = match parsed.file.as_deref() {
        Some(path) => match read_and_validate_manifest(Some(path)) {
            Ok(m) => Some(m),
            Err(msg) => {
                let _ = writeln!(err, "envs: {msg}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let profile = match load_optional_profile(env, err) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let cat_path = resolve_catalog_path(parsed.common.catalog.as_deref(), env, &profile);
    let session = match open_session(&cat_path, env, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let identity = match unlock_resolved_identity(&parsed.common, env, &profile, input, err) {
        Ok(id) => id,
        Err(code) => return code,
    };
    let trust = match open_trust_store(env, err) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let catalog_id = format_uuid(&session.state().catalog_id);
    if let Some(ref m) = manifest
        && m.catalog_id != catalog_id
    {
        let _ = writeln!(
            err,
            "envs: manifest catalog_id `{}` does not match open catalog `{catalog_id}`",
            m.catalog_id
        );
        return ExitCode::from(2);
    }
    let origin = resolve_broker_origin(parsed.broker.as_deref(), env);
    let client = match BrokerClient::new(&origin) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let Ok(state_dir) = state_dir_path(env, err) else {
        return ExitCode::FAILURE;
    };
    let journal_path = state_dir
        .join("broker-reconcile")
        .join(format!("{catalog_id}.json"));
    let mut ctx = ReconcileCtx {
        catalog_id,
        session,
        trust,
        identity,
        client,
        hub_origin: parsed.hub_origin,
        journal_path,
    };

    let report = match run_3way_doctor(&mut ctx, manifest.as_ref(), parsed.fix_orphans) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let clean = report.summary.conflict == 0
        && report.summary.uncertain == 0
        && report.summary.failed == 0
        && report.summary.orphan_readers == 0
        && report.summary.unsynced_policies == 0;
    if emit_report(&report, parsed.json_mode, out, err).is_err() {
        return ExitCode::FAILURE;
    }
    if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

struct PlanApplyOpts {
    common: CommonOpts,
    file: Option<String>,
    plan_hash: Option<String>,
    out_approval_request: Option<String>,
    ttl_seconds: Option<u64>,
    approval_bundle: Option<String>,
    broker: Option<String>,
    hub_origin: Option<String>,
    json_mode: bool,
}

struct DoctorOpts {
    common: CommonOpts,
    file: Option<String>,
    fix_orphans: bool,
    broker: Option<String>,
    hub_origin: Option<String>,
    json_mode: bool,
}

fn parse_plan_apply(
    mut args: impl Iterator<Item = String>,
    allow_apply_flags: bool,
) -> Result<PlanApplyOpts, String> {
    let mut out = PlanApplyOpts {
        common: CommonOpts::default(),
        file: None,
        plan_hash: None,
        out_approval_request: None,
        ttl_seconds: None,
        approval_bundle: None,
        broker: None,
        hub_origin: None,
        json_mode: false,
    };
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--file" => out.file = Some(next_flag_val(&mut args, "--file")?),
            "--plan-hash" if allow_apply_flags => {
                let h = next_flag_val(&mut args, "--plan-hash")?;
                validate_sha256_prefixed(&h, "--plan-hash")?;
                out.plan_hash = Some(h);
            }
            "--approval-bundle" if allow_apply_flags => {
                out.approval_bundle = Some(next_flag_val(&mut args, "--approval-bundle")?);
            }
            "--out-approval-request" if !allow_apply_flags => {
                out.out_approval_request =
                    Some(next_flag_val(&mut args, "--out-approval-request")?);
            }
            "--ttl-seconds" if !allow_apply_flags => {
                let raw = next_flag_val(&mut args, "--ttl-seconds")?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|_| "--ttl-seconds must be an integer 60..=86400".to_owned())?;
                if !(60..=86_400).contains(&secs) {
                    return Err("--ttl-seconds must be between 60 and 86400".to_owned());
                }
                out.ttl_seconds = Some(secs);
            }
            "--broker" => out.broker = Some(next_flag_val(&mut args, "--broker")?),
            "--hub-origin" => out.hub_origin = Some(next_flag_val(&mut args, "--hub-origin")?),
            "--json" => out.json_mode = true,
            other => return Err(format!("unknown option {}", other.escape_debug())),
        }
    }
    if out.file.is_none() {
        return Err("missing required --file <manifest>".to_owned());
    }
    Ok(out)
}

fn parse_doctor(mut args: impl Iterator<Item = String>) -> Result<DoctorOpts, String> {
    let mut out = DoctorOpts {
        common: CommonOpts::default(),
        file: None,
        fix_orphans: false,
        broker: None,
        hub_origin: None,
        json_mode: false,
    };
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--file" => out.file = Some(next_flag_val(&mut args, "--file")?),
            "--fix-orphans" => out.fix_orphans = true,
            "--broker" => out.broker = Some(next_flag_val(&mut args, "--broker")?),
            "--hub-origin" => out.hub_origin = Some(next_flag_val(&mut args, "--hub-origin")?),
            "--json" => out.json_mode = true,
            other => return Err(format!("unknown option {}", other.escape_debug())),
        }
    }
    Ok(out)
}

fn next_flag_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn validate_sha256_prefixed(val: &str, flag: &str) -> Result<(), String> {
    let Some(hex) = val.strip_prefix("sha256:") else {
        return Err(format!("{flag} must start with `sha256:`"));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!("{flag} must carry 64 lowercase hex digits"));
    }
    Ok(())
}

fn open_reconcile_ctx(
    common: &CommonOpts,
    broker_flag: Option<&str>,
    hub_origin: Option<String>,
    manifest_catalog_id: &str,
    env: &Env,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<ReconcileCtx, ExitCode> {
    let profile = load_optional_profile(env, err)?;
    let cat_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let session = open_session(&cat_path, env, err)?;
    let catalog_id = format_uuid(&session.state().catalog_id);
    if catalog_id != manifest_catalog_id {
        let _ = writeln!(
            err,
            "envs: manifest catalog_id `{manifest_catalog_id}` does not match open catalog `{catalog_id}`"
        );
        return Err(ExitCode::from(2));
    }
    let identity = unlock_resolved_identity(common, env, &profile, input, err)?;
    let trust = open_trust_store(env, err)?;
    let origin = resolve_broker_origin(broker_flag, env);
    let client = BrokerClient::new(&origin).map_err(|msg| {
        let _ = writeln!(err, "envs: {msg}");
        ExitCode::from(2)
    })?;
    let state_dir = state_dir_path(env, err)?;
    let journal_path = state_dir
        .join("broker-reconcile")
        .join(format!("{catalog_id}.json"));
    Ok(ReconcileCtx {
        catalog_id,
        session,
        trust,
        identity,
        client,
        hub_origin,
        journal_path,
    })
}

pub fn read_and_validate_manifest(path: Option<&str>) -> Result<ValidatedManifest, String> {
    let Some(raw_path) = path else {
        return Err("missing --file <manifest>".to_owned());
    };
    let meta = fs::symlink_metadata(raw_path)
        .map_err(|e| format!("cannot inspect manifest `{raw_path}`: {e}"))?;
    if !meta.is_file() {
        return Err("manifest path must be a regular file".to_owned());
    }
    let mut buf = Vec::new();
    let file =
        File::open(raw_path).map_err(|e| format!("cannot open manifest `{raw_path}`: {e}"))?;
    file.take(u64::try_from(MAX_MANIFEST_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read manifest: {e}"))?;
    if buf.len() > MAX_MANIFEST_BYTES {
        return Err("manifest exceeds 2 MiB limit".to_owned());
    }
    let text = String::from_utf8(buf).map_err(|_| "manifest must be valid UTF-8".to_owned())?;
    let clean = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let trimmed = clean.trim_start();
    let raw: RawManifest = if trimmed.starts_with('{') {
        serde_json::from_str(clean).map_err(|e| format!("invalid manifest JSON: {e}"))?
    } else {
        parse_toml_manifest(clean)?
    };
    validate_manifest(raw)
}

fn validate_manifest(raw: RawManifest) -> Result<ValidatedManifest, String> {
    if raw.schema_version != MANIFEST_SCHEMA {
        return Err(format!(
            "unsupported manifest schema_version `{}` (expected `{MANIFEST_SCHEMA}`)",
            raw.schema_version.escape_debug()
        ));
    }
    if raw.catalog_id != raw.catalog_id.to_ascii_lowercase() {
        return Err("manifest catalog_id must be lowercase UUIDv7".to_owned());
    }
    parse_uuidv7_strict(&raw.catalog_id)
        .map_err(|e| format!("manifest catalog_id must be UUIDv7: {e}"))?;
    if raw.policies.is_empty() {
        return Err("manifest `policies` array must not be empty".to_owned());
    }

    let mut seen_keys = BTreeSet::new();
    let mut policies = Vec::with_capacity(raw.policies.len());
    for (idx, p) in raw.policies.into_iter().enumerate() {
        validate_binding_id(&p.binding_id)
            .map_err(|m| format!("policies[{idx}].binding_id: {m}"))?;
        validate_pos_digits(&p.owner_id).map_err(|m| format!("policies[{idx}].owner_id: {m}"))?;
        validate_pos_digits(&p.repo_id).map_err(|m| format!("policies[{idx}].repo_id: {m}"))?;
        validate_exact_ref(&p.workflow_ref, false)
            .map_err(|m| format!("policies[{idx}].workflow_ref: {m}"))?;
        validate_exact_ref(&p.job_workflow_ref, false)
            .map_err(|m| format!("policies[{idx}].job_workflow_ref: {m}"))?;
        if p.job_workflow_ref != p.workflow_ref {
            validate_reusable_sha_pin(&p.job_workflow_ref)
                .map_err(|m| format!("policies[{idx}].job_workflow_ref: {m}"))?;
        }
        validate_exact_ref(&p.git_ref, true)
            .map_err(|m| format!("policies[{idx}].git_ref: {m}"))?;
        validate_event_name(&p.event_name)
            .map_err(|m| format!("policies[{idx}].event_name: {m}"))?;
        let env_clean = match p.environment {
            None => None,
            Some(s) => {
                if s.is_empty() || s.contains('*') {
                    return Err(format!(
                        "policies[{idx}].environment must be non-empty without `*` wildcards (omit or use null when unset)"
                    ));
                }
                Some(s)
            }
        };
        if !matches!(
            p.runner_environment.as_str(),
            "self-hosted" | "github-hosted"
        ) {
            return Err(format!(
                "policies[{idx}].runner_environment must be `self-hosted` or `github-hosted`"
            ));
        }
        if p.set_name.is_empty() || p.set_name.contains(':') || !valid_set_name(&p.set_name) {
            return Err(format!("policies[{idx}].set_name is invalid"));
        }
        let sorted_keys = validate_and_sort_keys(p.allowed_keys)
            .map_err(|m| format!("policies[{idx}].allowed_keys: {m}"))?;
        let policy_key = format!(
            "{}:{}:{}:{}:{}",
            raw.catalog_id, p.owner_id, p.repo_id, p.binding_id, p.set_name
        );
        if !seen_keys.insert(policy_key.clone()) {
            return Err(format!("duplicate policy_key `{policy_key}` in manifest"));
        }
        policies.push(ValidatedPolicy {
            binding_id: p.binding_id,
            policy_key,
            state: p.state,
            expected_policy_version: p.expected_policy_version,
            owner_id: p.owner_id,
            repo_id: p.repo_id,
            workflow_ref: p.workflow_ref,
            job_workflow_ref: p.job_workflow_ref,
            git_ref: p.git_ref,
            event_name: p.event_name,
            environment: env_clean,
            runner_environment: p.runner_environment,
            set_name: p.set_name,
            allowed_keys: sorted_keys,
        });
    }

    Ok(ValidatedManifest {
        catalog_id: raw.catalog_id,
        policies,
    })
}

fn validate_binding_id(val: &str) -> Result<(), String> {
    let bytes = val.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err("must be 1..=128 characters".to_owned());
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err("must start with `[a-z0-9]`".to_owned());
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err("must match `^[a-z0-9][a-z0-9._-]{0,127}$` (`:` is disallowed)".to_owned());
    }
    Ok(())
}

fn validate_pos_digits(val: &str) -> Result<(), String> {
    let bytes = val.as_bytes();
    if bytes.is_empty() || !matches!(bytes[0], b'1'..=b'9') || !bytes.iter().all(u8::is_ascii_digit)
    {
        return Err("must be a positive decimal integer string".to_owned());
    }
    Ok(())
}

fn validate_exact_ref(val: &str, require_refs_prefix: bool) -> Result<(), String> {
    if val.is_empty() || val.contains('*') {
        return Err("must be non-empty without `*` wildcards".to_owned());
    }
    if require_refs_prefix && !val.starts_with("refs/") {
        return Err("must start with `refs/`".to_owned());
    }
    Ok(())
}

fn validate_reusable_sha_pin(val: &str) -> Result<(), String> {
    let Some((prefix, suffix)) = val.rsplit_once('@') else {
        return Err("reusable job_workflow_ref must pin `@<40-hex-sha>`".to_owned());
    };
    if prefix.is_empty()
        || suffix.len() != 40
        || !suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("reusable job_workflow_ref must pin full 40 lowercase hex SHA".to_owned());
    }
    Ok(())
}

fn validate_event_name(val: &str) -> Result<(), String> {
    if val.is_empty() || val.contains('*') {
        return Err("must be non-empty without `*`".to_owned());
    }
    if matches!(
        val,
        "pull_request"
            | "pull_request_target"
            | "pull_request_review"
            | "pull_request_review_comment"
    ) {
        return Err(format!("untrusted PR event `{val}` is prohibited"));
    }
    Ok(())
}

fn validate_and_sort_keys(keys: Vec<String>) -> Result<Vec<String>, String> {
    if keys.is_empty() {
        return Err("must contain at least one key".to_owned());
    }
    let mut set = BTreeSet::new();
    for k in keys {
        if k.is_empty()
            || matches!(k.as_str(), "__proto__" | "constructor" | "prototype")
            || k.contains('=')
            || k.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(format!("invalid key name `{}`", k.escape_debug()));
        }
        if !set.insert(k.clone()) {
            return Err(format!("duplicate key `{}`", k.escape_debug()));
        }
    }
    Ok(set.into_iter().collect())
}

fn parse_toml_manifest(text: &str) -> Result<RawManifest, String> {
    let mut schema_version: Option<String> = None;
    let mut catalog_id: Option<String> = None;
    let mut policies: Vec<BTreeMap<String, Value>> = Vec::new();
    let mut in_policy = false;

    let lines: Vec<&str> = text.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = strip_toml_comment(lines[idx]).trim();
        idx += 1;
        if line.is_empty() {
            continue;
        }
        if line == "[[policies]]" {
            in_policy = true;
            policies.push(BTreeMap::new());
            continue;
        }
        if line.starts_with('[') {
            return Err(format!("unsupported TOML section `{line}` in manifest"));
        }
        let Some((k_raw, v_start)) = line.split_once('=') else {
            return Err(format!("malformed TOML line `{line}`"));
        };
        let key = k_raw.trim();
        let mut val_text = v_start.trim().to_owned();
        if val_text.starts_with('[') && !val_text.ends_with(']') {
            while idx < lines.len() {
                let cont = strip_toml_comment(lines[idx]).trim();
                idx += 1;
                if cont.is_empty() {
                    continue;
                }
                val_text.push(' ');
                val_text.push_str(cont);
                if cont.ends_with(']') {
                    break;
                }
            }
        }
        let val = parse_toml_value(val_text.trim())?;
        if in_policy {
            let map = policies.last_mut().ok_or("internal TOML parser error")?;
            if map.contains_key(key) {
                return Err(format!("duplicate policy field `{}`", key.escape_debug()));
            }
            map.insert(key.to_owned(), val);
        } else {
            match key {
                "schema_version" => {
                    if schema_version.is_some() {
                        return Err("duplicate `schema_version`".to_owned());
                    }
                    schema_version = Some(toml_as_string(&val, "schema_version")?);
                }
                "catalog_id" => {
                    if catalog_id.is_some() {
                        return Err("duplicate `catalog_id`".to_owned());
                    }
                    catalog_id = Some(toml_as_string(&val, "catalog_id")?);
                }
                other => {
                    return Err(format!(
                        "unknown root field `{}` in TOML manifest",
                        other.escape_debug()
                    ));
                }
            }
        }
    }

    let mut raw_policies = Vec::with_capacity(policies.len());
    for map in policies {
        let obj = serde_json::Value::Object(map.into_iter().collect());
        let entry: RawPolicyEntry = serde_json::from_value(obj)
            .map_err(|e| format!("invalid TOML [[policies]] entry: {e}"))?;
        raw_policies.push(entry);
    }

    Ok(RawManifest {
        schema_version: schema_version.ok_or("missing `schema_version` in TOML manifest")?,
        catalog_id: catalog_id.ok_or("missing `catalog_id` in TOML manifest")?,
        policies: raw_policies,
    })
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double_quote = false;
    let mut in_single_quote = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double_quote => escaped = true,
            '"' if !in_single_quote => in_double_quote = !in_double_quote,
            '\'' if !in_double_quote => in_single_quote = !in_single_quote,
            '#' if !in_double_quote && !in_single_quote => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_toml_value(raw: &str) -> Result<Value, String> {
    if raw.starts_with('"') {
        let s: String =
            serde_json::from_str(raw).map_err(|e| format!("invalid TOML string `{raw}`: {e}"))?;
        return Ok(Value::String(s));
    }
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        return Ok(Value::String(raw[1..raw.len() - 1].to_owned()));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        let inner = raw[1..raw.len() - 1].trim();
        let mut items = Vec::new();
        if !inner.is_empty() {
            for part in split_toml_array(inner)? {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                items.push(parse_toml_value(p)?);
            }
        }
        return Ok(Value::Array(items));
    }
    if let Ok(n) = raw.parse::<u64>() {
        return Ok(Value::Number(n.into()));
    }
    Err(format!("unsupported TOML literal `{raw}`"))
}

fn split_toml_array(inner: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_double_quote = false;
    let mut in_single_quote = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double_quote => {
                cur.push(ch);
                escaped = true;
            }
            '"' if !in_single_quote => {
                in_double_quote = !in_double_quote;
                cur.push(ch);
            }
            '\'' if !in_double_quote => {
                in_single_quote = !in_single_quote;
                cur.push(ch);
            }
            ',' if !in_double_quote && !in_single_quote => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if in_double_quote || in_single_quote {
        return Err("unterminated string inside TOML array".to_owned());
    }
    out.push(cur);
    Ok(out)
}

fn toml_as_string(v: &Value, field: &str) -> Result<String, String> {
    v.as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("`{field}` must be a string"))
}

fn fetch_broker_snapshot(ctx: &ReconcileCtx) -> Result<BrokerSnapshot, String> {
    let pol_path = format!("/v1/catalogs/{}/policies", ctx.catalog_id);
    let pol_reply = ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &pol_path,
        "include_tombstones=1",
        &ctx.catalog_id,
        &[],
    )?;
    if pol_reply.status != 200 {
        let (code, msg, _) = pol_reply.parse_error();
        return Err(format!(
            "broker error ({}, {code}): {msg}",
            pol_reply.status
        ));
    }
    let pol_list: RemotePoliciesListView = serde_json::from_slice(&pol_reply.body)
        .map_err(|_| "malformed /policies response JSON".to_owned())?;

    let prep_path = format!("/v1/catalogs/{}/prepared-readers", ctx.catalog_id);
    let prep_reply = ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &prep_path,
        "",
        &ctx.catalog_id,
        &[],
    )?;
    if prep_reply.status != 200 {
        let (code, msg, _) = prep_reply.parse_error();
        return Err(format!(
            "broker /prepared-readers error ({}, {code}): {msg}",
            prep_reply.status
        ));
    }
    let prep_list: RemotePreparedListView = serde_json::from_slice(&prep_reply.body)
        .map_err(|_| "malformed /prepared-readers response JSON".to_owned())?;
    let mut prepared_by_id = BTreeMap::new();
    for p in prep_list.prepared_readers {
        prepared_by_id.insert(p.policy_id.clone(), p);
    }

    let mut policies_by_key = BTreeMap::new();
    let mut policies_by_id = BTreeMap::new();
    for p in pol_list.policies {
        if let Some(ref pk) = p.policy_key {
            policies_by_key.insert(pk.clone(), p.clone());
        }
        policies_by_id.insert(p.policy_id.clone(), p);
    }
    let tombstones: BTreeSet<String> = pol_list
        .tombstones
        .into_iter()
        .map(|t| t.policy_id)
        .collect();

    Ok(BrokerSnapshot {
        policies_by_key,
        policies_by_id,
        tombstones,
        prepared_by_id,
    })
}

fn hub_grant_state_for_reader(
    session: &Session,
    hub_check: &HubSyncCheck,
    reader_fp: Option<&str>,
    set_name: &str,
) -> (String, String) {
    let Some(fp) = reader_fp else {
        return ("absent".to_owned(), "absent".to_owned());
    };
    let Some(id_rec) = session.state().identities.get(fp) else {
        return ("absent".to_owned(), "absent".to_owned());
    };
    if id_rec.role != Some(envs_core::op::Role::Reader) {
        return ("orphan".to_owned(), "unknown".to_owned());
    }
    let holds_set = session
        .state()
        .set_by_name(set_name)
        .is_some_and(|s| session.state().holds(fp, &s.id));
    if !holds_set {
        return ("orphan".to_owned(), "unknown".to_owned());
    }
    let hub_state = match hub_check {
        HubSyncCheck::InSync { .. } => "synced",
        HubSyncCheck::PendingPush { .. } => "pending_push",
        HubSyncCheck::Behind { .. }
        | HubSyncCheck::Diverged { .. }
        | HubSyncCheck::Unlinked
        | HubSyncCheck::Unknown { .. } => "unknown",
    };
    ("granted".to_owned(), hub_state.to_owned())
}

#[allow(clippy::too_many_lines)]
fn compute_plan_report(
    ctx: &ReconcileCtx,
    manifest: &ValidatedManifest,
    schema_version: &'static str,
) -> Result<ReconcileReport, String> {
    let snap = fetch_broker_snapshot(ctx)?;
    let hub_check = check_hub_sync(
        &ctx.session,
        &ctx.trust,
        ctx.identity.identity(),
        ctx.hub_origin.as_deref(),
    );

    let mut items = Vec::with_capacity(manifest.policies.len());
    for target in &manifest.policies {
        let remote = snap.policies_by_key.get(&target.policy_key);
        let item = match (target.state, remote) {
            (DesiredState::Present, Some(rem)) => {
                let (local_state, hub_state) = hub_grant_state_for_reader(
                    &ctx.session,
                    &hub_check,
                    Some(&rem.reader_fingerprint),
                    &target.set_name,
                );
                let changed = diff_policy_fields(target, rem);
                if rem.policy_version != target.expected_policy_version {
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: Some(rem.policy_id.clone()),
                        action: if changed.is_empty() {
                            "noop".to_owned()
                        } else {
                            "update".to_owned()
                        },
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: Some(rem.policy_version),
                        changed_fields: changed,
                        broker_state: "active".to_owned(),
                        local_reader_state: local_state,
                        hub_grant_state: hub_state,
                        result: "conflict".to_owned(),
                        error_code: Some("version_conflict".to_owned()),
                        retryable: false,
                    }
                } else if changed.is_empty() && local_state == "granted" && hub_state == "synced" {
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: Some(rem.policy_id.clone()),
                        action: "noop".to_owned(),
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: Some(rem.policy_version),
                        changed_fields: Vec::new(),
                        broker_state: "active".to_owned(),
                        local_reader_state: local_state,
                        hub_grant_state: hub_state,
                        result: "noop".to_owned(),
                        error_code: None,
                        retryable: false,
                    }
                } else if changed.is_empty() {
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: Some(rem.policy_id.clone()),
                        action: "update".to_owned(),
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: Some(rem.policy_version),
                        changed_fields: vec!["reader_grant_parity".to_owned()],
                        broker_state: "active".to_owned(),
                        local_reader_state: local_state,
                        hub_grant_state: hub_state,
                        result: "planned".to_owned(),
                        error_code: None,
                        retryable: false,
                    }
                } else {
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: Some(rem.policy_id.clone()),
                        action: "update".to_owned(),
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: Some(rem.policy_version),
                        changed_fields: changed,
                        broker_state: "active".to_owned(),
                        local_reader_state: local_state,
                        hub_grant_state: hub_state,
                        result: "planned".to_owned(),
                        error_code: None,
                        retryable: false,
                    }
                }
            }
            (DesiredState::Present, None) => {
                if target.expected_policy_version != 0 {
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: None,
                        action: "add".to_owned(),
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: None,
                        changed_fields: Vec::new(),
                        broker_state: "absent".to_owned(),
                        local_reader_state: "absent".to_owned(),
                        hub_grant_state: "absent".to_owned(),
                        result: "conflict".to_owned(),
                        error_code: Some("version_conflict".to_owned()),
                        retryable: false,
                    }
                } else {
                    let prep = snap
                        .prepared_by_id
                        .values()
                        .find(|p| !p.used && p.policy_key.as_deref() == Some(&target.policy_key));
                    let (broker_state, pid, local_state, hub_state) = match prep {
                        Some(pr) => {
                            let (ls, hs) = hub_grant_state_for_reader(
                                &ctx.session,
                                &hub_check,
                                Some(&pr.reader_fingerprint),
                                &target.set_name,
                            );
                            ("prepared".to_owned(), Some(pr.policy_id.clone()), ls, hs)
                        }
                        None => (
                            "absent".to_owned(),
                            None,
                            "absent".to_owned(),
                            "absent".to_owned(),
                        ),
                    };
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: pid,
                        action: "add".to_owned(),
                        expected_policy_version: 0,
                        actual_policy_version: None,
                        changed_fields: vec!["policy".to_owned()],
                        broker_state,
                        local_reader_state: local_state,
                        hub_grant_state: hub_state,
                        result: "planned".to_owned(),
                        error_code: None,
                        retryable: false,
                    }
                }
            }
            (DesiredState::Absent, Some(rem)) => {
                let (local_state, hub_state) = hub_grant_state_for_reader(
                    &ctx.session,
                    &hub_check,
                    Some(&rem.reader_fingerprint),
                    &target.set_name,
                );
                let conflict = rem.policy_version != target.expected_policy_version;
                ReportItem {
                    policy_key: target.policy_key.clone(),
                    policy_id: Some(rem.policy_id.clone()),
                    action: "revoke".to_owned(),
                    expected_policy_version: target.expected_policy_version,
                    actual_policy_version: Some(rem.policy_version),
                    changed_fields: if conflict {
                        Vec::new()
                    } else {
                        vec!["state".to_owned()]
                    },
                    broker_state: "active".to_owned(),
                    local_reader_state: local_state,
                    hub_grant_state: hub_state,
                    result: if conflict { "conflict" } else { "planned" }.to_owned(),
                    error_code: if conflict {
                        Some("version_conflict".to_owned())
                    } else {
                        None
                    },
                    retryable: false,
                }
            }
            (DesiredState::Absent, None) => {
                if target.expected_policy_version != 0 {
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: None,
                        action: "revoke".to_owned(),
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: None,
                        changed_fields: Vec::new(),
                        broker_state: "absent".to_owned(),
                        local_reader_state: "absent".to_owned(),
                        hub_grant_state: "absent".to_owned(),
                        result: "conflict".to_owned(),
                        error_code: Some("version_conflict".to_owned()),
                        retryable: false,
                    }
                } else {
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: None,
                        action: "noop".to_owned(),
                        expected_policy_version: 0,
                        actual_policy_version: None,
                        changed_fields: Vec::new(),
                        broker_state: "absent".to_owned(),
                        local_reader_state: "absent".to_owned(),
                        hub_grant_state: "absent".to_owned(),
                        result: "noop".to_owned(),
                        error_code: None,
                        retryable: false,
                    }
                }
            }
        };
        items.push(item);
    }

    let plan_hash = compute_plan_hash(&ctx.catalog_id, &items);
    let summary = summarize_items(&items, None);
    Ok(ReconcileReport {
        schema_version,
        catalog_id: ctx.catalog_id.clone(),
        catalog_head_seq: ctx.session.state().head_seq(),
        plan_hash,
        summary,
        items,
        undeclared_orphans: None,
    })
}

fn diff_policy_permission_fields(
    target: &ValidatedPolicy,
    expected_set_id: Option<&str>,
    rem: &RemotePolicyView,
    include_binding_id: bool,
) -> Vec<String> {
    let mut changed = Vec::new();
    if include_binding_id && rem.binding_id.as_deref() != Some(target.binding_id.as_str()) {
        changed.push("binding_id".to_owned());
    }
    if rem.repository_owner_id != target.owner_id {
        changed.push("owner_id".to_owned());
    }
    if rem.repository_id != target.repo_id {
        changed.push("repo_id".to_owned());
    }
    if rem.workflow_ref != target.workflow_ref {
        changed.push("workflow_ref".to_owned());
    }
    if rem.job_workflow_ref != target.job_workflow_ref {
        changed.push("job_workflow_ref".to_owned());
    }
    if rem.git_ref != target.git_ref {
        changed.push("git_ref".to_owned());
    }
    if rem.environment != target.environment {
        changed.push("environment".to_owned());
    }
    if rem.event_name.as_deref() != Some(target.event_name.as_str()) {
        changed.push("event_name".to_owned());
    }
    if rem.runner_environment.as_deref() != Some(target.runner_environment.as_str()) {
        changed.push("runner_environment".to_owned());
    }
    let mut rem_keys = rem.allowed_keys.clone();
    rem_keys.sort();
    if rem_keys != target.allowed_keys {
        changed.push("allowed_keys".to_owned());
    }
    if let Some(exp_sid) = expected_set_id
        && rem.set_id.as_deref() != Some(exp_sid)
    {
        changed.push("set_id".to_owned());
    }
    if rem.set_name != target.set_name {
        changed.push("set_name".to_owned());
    }
    changed.sort();
    changed
}

fn diff_policy_fields(target: &ValidatedPolicy, rem: &RemotePolicyView) -> Vec<String> {
    diff_policy_permission_fields(target, None, rem, true)
}

fn compute_plan_hash(catalog_id: &str, items: &[ReportItem]) -> String {
    let canon: Vec<Value> = items
        .iter()
        .map(|i| {
            json!({
                "policy_key": i.policy_key,
                "policy_id": i.policy_id,
                "action": i.action,
                "expected_policy_version": i.expected_policy_version,
                "actual_policy_version": i.actual_policy_version,
                "changed_fields": i.changed_fields,
            })
        })
        .collect();
    let raw = serde_json::to_vec(&json!({
        "catalog_id": catalog_id,
        "policies": canon,
    }))
    .unwrap_or_default();
    let digest = sha256(&ctx("broker-v1.1-plan", &[&raw]));
    format!("sha256:{}", hex_lower(&digest))
}

fn compute_mutation_request_hash(
    action: &str,
    catalog_id: &str,
    policy_id: &str,
    target: &ValidatedPolicy,
) -> String {
    let raw = serde_json::to_vec(&json!({
        "action": action,
        "catalog_id": catalog_id,
        "policy_id": policy_id,
        "policy_key": target.policy_key,
        "binding_id": target.binding_id,
        "expected_policy_version": target.expected_policy_version,
        "owner_id": target.owner_id,
        "repo_id": target.repo_id,
        "workflow_ref": target.workflow_ref,
        "job_workflow_ref": target.job_workflow_ref,
        "git_ref": target.git_ref,
        "environment": target.environment,
        "event_name": target.event_name,
        "runner_environment": target.runner_environment,
        "set_name": target.set_name,
        "allowed_keys": target.allowed_keys,
    }))
    .unwrap_or_default();
    let digest = sha256(&ctx("broker-v1.1-req", &[&raw]));
    format!("sha256:{}", hex_lower(&digest))
}

fn compute_prepare_request_hash(catalog_id: &str, policy_id: &str, policy_key: &str) -> String {
    let raw = serde_json::to_vec(&json!({
        "catalog_id": catalog_id,
        "policy_id": policy_id,
        "policy_key": policy_key,
    }))
    .unwrap_or_default();
    let digest = sha256(&ctx("broker-v1.1-prep", &[&raw]));
    format!("sha256:{}", hex_lower(&digest))
}

#[allow(clippy::too_many_lines)]
fn execute_item(
    ctx: &mut ReconcileCtx,
    journal: &mut ReconcileJournal,
    target: &ValidatedPolicy,
    planned: ReportItem,
) -> ReportItem {
    if planned.action == "noop" {
        return planned;
    }

    if planned.action == "revoke" {
        return execute_revoke(ctx, journal, target, planned);
    }

    let is_add = planned.action == "add";
    let old_reader_fp = if is_add {
        None
    } else {
        fetch_policy_reader_fp(ctx, planned.policy_id.as_deref())
    };

    let (commit_req_id, prep_req_id, policy_id, req_hash, prep_hash, existing_entry) =
        if let Some(prev) = journal.entries.get(&target.policy_key).cloned() {
            let h = compute_mutation_request_hash(
                &planned.action,
                &ctx.catalog_id,
                &prev.policy_id,
                target,
            );
            let ph =
                compute_prepare_request_hash(&ctx.catalog_id, &prev.policy_id, &target.policy_key);
            if prev.action == planned.action && prev.request_hash == h {
                (
                    prev.commit_request_id.clone(),
                    prev.prepare_request_id.clone(),
                    prev.policy_id.clone(),
                    h,
                    ph,
                    Some(prev),
                )
            } else {
                // Previous request had different inputs: check whether its commit succeeded before replacing.
                match probe_commit_status(
                    ctx,
                    &prev.commit_request_id,
                    &prev.policy_id,
                    prev.expected_policy_version,
                    prev.reader_fingerprint.as_deref(),
                    &prev.request_hash,
                ) {
                    CommitProbe::Committed { .. } => {
                        let _ = journal.entries.remove(&target.policy_key);
                        let _ = save_journal(&ctx.journal_path, journal);
                        return ReportItem {
                            policy_key: target.policy_key.clone(),
                            policy_id: Some(prev.policy_id),
                            action: planned.action,
                            expected_policy_version: target.expected_policy_version,
                            actual_policy_version: planned.actual_policy_version,
                            changed_fields: planned.changed_fields,
                            broker_state: "active".to_owned(),
                            local_reader_state: planned.local_reader_state,
                            hub_grant_state: planned.hub_grant_state,
                            result: "conflict".to_owned(),
                            error_code: Some("version_conflict".to_owned()),
                            retryable: false,
                        };
                    }
                    CommitProbe::Uncertain => {
                        return uncertain_item(
                            target,
                            Some(prev.policy_id),
                            planned,
                            "broker_commit_uncertain",
                        );
                    }
                    CommitProbe::Absent => {
                        if let Some(ref old_fp) = prev.reader_fingerprint
                            && prev.created_in_this_request
                            && compensate_local_reader(ctx, old_fp, &prev.set_name).is_err()
                        {
                            return ReportItem {
                                policy_key: target.policy_key.clone(),
                                policy_id: Some(prev.policy_id),
                                action: planned.action,
                                expected_policy_version: target.expected_policy_version,
                                actual_policy_version: planned.actual_policy_version,
                                changed_fields: planned.changed_fields,
                                broker_state: "absent".to_owned(),
                                local_reader_state: "orphan".to_owned(),
                                hub_grant_state: "pending_push".to_owned(),
                                result: "compensation_failed".to_owned(),
                                error_code: Some("compensation_failed".to_owned()),
                                retryable: true,
                            };
                        }
                        let policy_uuid = planned
                            .policy_id
                            .clone()
                            .unwrap_or_else(|| format_uuid(&uuid_v7().unwrap_or([0; 16])));
                        let crid = fresh_req_id("req");
                        let prep_req_id = format!("{crid}_prep");
                        let commit_hash = compute_mutation_request_hash(
                            &planned.action,
                            &ctx.catalog_id,
                            &policy_uuid,
                            target,
                        );
                        let prep_hash = compute_prepare_request_hash(
                            &ctx.catalog_id,
                            &policy_uuid,
                            &target.policy_key,
                        );
                        (crid, prep_req_id, policy_uuid, commit_hash, prep_hash, None)
                    }
                }
            }
        } else {
            let policy_uuid = planned
                .policy_id
                .clone()
                .unwrap_or_else(|| format_uuid(&uuid_v7().unwrap_or([0; 16])));
            let crid = fresh_req_id("req");
            let prep_req_id = format!("{crid}_prep");
            let commit_hash = compute_mutation_request_hash(
                &planned.action,
                &ctx.catalog_id,
                &policy_uuid,
                target,
            );
            let prep_hash =
                compute_prepare_request_hash(&ctx.catalog_id, &policy_uuid, &target.policy_key);
            (crid, prep_req_id, policy_uuid, commit_hash, prep_hash, None)
        };

    // If replaying from journal, check if the previous PUT already committed before re-running prepare!
    if let Some(ref prev) = existing_entry {
        match probe_commit_status(
            ctx,
            &commit_req_id,
            &policy_id,
            target.expected_policy_version,
            prev.reader_fingerprint.as_deref(),
            &req_hash,
        ) {
            CommitProbe::Committed {
                policy_version,
                reader_fingerprint,
            } => {
                let effective_fp = reader_fingerprint.or_else(|| prev.reader_fingerprint.clone());
                let hub_ok = ensure_hub_synced_after_commit(ctx);
                if let Some(ref old_fp) = old_reader_fp
                    && Some(old_fp.as_str()) != effective_fp.as_deref()
                {
                    let _ = revoke_local_reader(ctx, old_fp);
                    let _ = sync_catalog_to_hub(
                        &ctx.session,
                        &ctx.trust,
                        ctx.identity.identity(),
                        ctx.hub_origin.as_deref(),
                    );
                }
                let _ = journal.entries.remove(&target.policy_key);
                let _ = save_journal(&ctx.journal_path, journal);
                return ReportItem {
                    policy_key: target.policy_key.clone(),
                    policy_id: Some(policy_id),
                    action: planned.action,
                    expected_policy_version: target.expected_policy_version,
                    actual_policy_version: policy_version
                        .or(Some(target.expected_policy_version + 1)),
                    changed_fields: Vec::new(),
                    broker_state: "active".to_owned(),
                    local_reader_state: if effective_fp.is_some() {
                        "granted"
                    } else {
                        "unknown"
                    }
                    .to_owned(),
                    hub_grant_state: if hub_ok { "synced" } else { "pending_push" }.to_owned(),
                    result: "applied".to_owned(),
                    error_code: None,
                    retryable: false,
                };
            }
            CommitProbe::Uncertain => {
                return uncertain_item(target, Some(policy_id), planned, "broker_commit_uncertain");
            }
            CommitProbe::Absent => {}
        }
    }

    // Persist intent before network prepare.
    let mut entry = JournalEntry {
        commit_request_id: commit_req_id.clone(),
        prepare_request_id: prep_req_id.clone(),
        policy_id: policy_id.clone(),
        policy_key: target.policy_key.clone(),
        action: planned.action.clone(),
        expected_policy_version: target.expected_policy_version,
        request_hash: req_hash.clone(),
        prepare_request_hash: prep_hash.clone(),
        set_name: target.set_name.clone(),
        reader_fingerprint: existing_entry
            .as_ref()
            .and_then(|e| e.reader_fingerprint.clone()),
        created_in_this_request: existing_entry
            .as_ref()
            .is_some_and(|e| e.created_in_this_request),
    };
    journal
        .entries
        .insert(target.policy_key.clone(), entry.clone());
    if save_journal(&ctx.journal_path, journal).is_err() {
        return ReportItem {
            policy_key: target.policy_key.clone(),
            policy_id: Some(policy_id),
            action: planned.action,
            expected_policy_version: target.expected_policy_version,
            actual_policy_version: planned.actual_policy_version,
            changed_fields: planned.changed_fields,
            broker_state: planned.broker_state,
            local_reader_state: planned.local_reader_state,
            hub_grant_state: planned.hub_grant_state,
            result: "failed".to_owned(),
            error_code: Some("journal_write_failed".to_owned()),
            retryable: true,
        };
    }

    // Step 1: POST /policies/prepare (with post-prepare response-loss recovery & 409 guard).
    let prep = match run_idempotent_prepare(ctx, &entry) {
        Ok(p) => p,
        Err(PrepareFailure::IdempotencyConflict) => {
            return ReportItem {
                policy_key: target.policy_key.clone(),
                policy_id: Some(policy_id),
                action: planned.action,
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: planned.actual_policy_version,
                changed_fields: planned.changed_fields,
                broker_state: planned.broker_state,
                local_reader_state: planned.local_reader_state,
                hub_grant_state: planned.hub_grant_state,
                result: "conflict".to_owned(),
                error_code: Some("idempotency_conflict".to_owned()),
                retryable: false,
            };
        }
        Err(PrepareFailure::Deterministic {
            status_code,
            message,
        }) => {
            let _ = message;
            let _ = journal.entries.remove(&target.policy_key);
            let _ = save_journal(&ctx.journal_path, journal);
            return ReportItem {
                policy_key: target.policy_key.clone(),
                policy_id: Some(policy_id),
                action: planned.action,
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: planned.actual_policy_version,
                changed_fields: planned.changed_fields,
                broker_state: planned.broker_state,
                local_reader_state: planned.local_reader_state,
                hub_grant_state: planned.hub_grant_state,
                result: if status_code == "version_conflict"
                    || status_code == "policy_key_conflict"
                    || status_code == "policy_tombstoned"
                {
                    "conflict".to_owned()
                } else {
                    "failed".to_owned()
                },
                error_code: Some(status_code),
                retryable: false,
            };
        }
        Err(PrepareFailure::Uncertain) => {
            return uncertain_item(target, Some(policy_id), planned, "broker_prepare_uncertain");
        }
    };

    // Step 2: Grant Reader locally (only if not yet granted).
    let (Ok(x_pub), Ok(ed_pub)) = (
        decode_hex_key::<32>(&prep.reader_x25519_hex),
        decode_hex_key::<32>(&prep.reader_ed25519_hex),
    ) else {
        return ReportItem {
            policy_key: target.policy_key.clone(),
            policy_id: Some(policy_id),
            action: planned.action,
            expected_policy_version: target.expected_policy_version,
            actual_policy_version: planned.actual_policy_version,
            changed_fields: planned.changed_fields,
            broker_state: "prepared".to_owned(),
            local_reader_state: planned.local_reader_state,
            hub_grant_state: planned.hub_grant_state,
            result: "failed".to_owned(),
            error_code: Some("invalid_broker_reader_key".to_owned()),
            retryable: false,
        };
    };

    let already_exists = ctx
        .session
        .state()
        .identities
        .get(&prep.reader_fingerprint)
        .is_some_and(|r| r.role.is_some());
    if !already_exists {
        let label = format!("envs-broker:{}", prep.policy_id);
        let fp_res = ctx.session.identity_add(
            ctx.identity.identity(),
            &x_pub,
            &ed_pub,
            envs_core::op::Role::Reader,
            &label,
        );
        match fp_res {
            Ok(fp) if fp == prep.reader_fingerprint => {
                entry.reader_fingerprint = Some(fp.clone());
                entry.created_in_this_request = true;
                journal
                    .entries
                    .insert(target.policy_key.clone(), entry.clone());
                let _ = save_journal(&ctx.journal_path, journal);
            }
            _ => {
                return ReportItem {
                    policy_key: target.policy_key.clone(),
                    policy_id: Some(policy_id),
                    action: planned.action,
                    expected_policy_version: target.expected_policy_version,
                    actual_policy_version: planned.actual_policy_version,
                    changed_fields: planned.changed_fields,
                    broker_state: "prepared".to_owned(),
                    local_reader_state: planned.local_reader_state,
                    hub_grant_state: planned.hub_grant_state,
                    result: "failed".to_owned(),
                    error_code: Some("local_reader_add_failed".to_owned()),
                    retryable: true,
                };
            }
        }
    }

    let holds_set = ctx
        .session
        .state()
        .set_by_name(&target.set_name)
        .is_some_and(|s| ctx.session.state().holds(&prep.reader_fingerprint, &s.id));
    if !holds_set
        && let Err(e) = ctx.session.set_grant(
            ctx.identity.identity(),
            &target.set_name,
            &prep.reader_fingerprint,
        )
    {
        let _ = e;
        let comp_ok = if entry.created_in_this_request {
            compensate_local_reader(ctx, &prep.reader_fingerprint, &target.set_name).is_ok()
        } else {
            true
        };
        if comp_ok {
            let _ = journal.entries.remove(&target.policy_key);
            let _ = save_journal(&ctx.journal_path, journal);
        }
        return ReportItem {
            policy_key: target.policy_key.clone(),
            policy_id: Some(policy_id),
            action: planned.action,
            expected_policy_version: target.expected_policy_version,
            actual_policy_version: planned.actual_policy_version,
            changed_fields: planned.changed_fields,
            broker_state: "prepared".to_owned(),
            local_reader_state: if comp_ok { "absent" } else { "orphan" }.to_owned(),
            hub_grant_state: "absent".to_owned(),
            result: if comp_ok {
                "compensated"
            } else {
                "compensation_failed"
            }
            .to_owned(),
            error_code: Some(
                if comp_ok {
                    "local_set_grant_failed"
                } else {
                    "compensation_failed"
                }
                .to_owned(),
            ),
            retryable: true,
        };
    }

    // Step 3: Push local grants to Hub v2 and verify remote sync BEFORE activating on Broker!
    if sync_catalog_to_hub(
        &ctx.session,
        &ctx.trust,
        ctx.identity.identity(),
        ctx.hub_origin.as_deref(),
    )
    .is_err()
    {
        if entry.created_in_this_request {
            if revoke_local_reader(ctx, &prep.reader_fingerprint).is_ok() {
                let hub_synced_after_revoke = sync_catalog_to_hub(
                    &ctx.session,
                    &ctx.trust,
                    ctx.identity.identity(),
                    ctx.hub_origin.as_deref(),
                )
                .is_ok();
                let _ = journal.entries.remove(&target.policy_key);
                let _ = save_journal(&ctx.journal_path, journal);
                return ReportItem {
                    policy_key: target.policy_key.clone(),
                    policy_id: Some(policy_id),
                    action: planned.action,
                    expected_policy_version: target.expected_policy_version,
                    actual_policy_version: planned.actual_policy_version,
                    changed_fields: planned.changed_fields,
                    broker_state: "prepared".to_owned(),
                    local_reader_state: if old_reader_fp.is_some() {
                        "granted"
                    } else {
                        "absent"
                    }
                    .to_owned(),
                    hub_grant_state: if hub_synced_after_revoke {
                        if old_reader_fp.is_some() {
                            "synced"
                        } else {
                            "absent"
                        }
                    } else {
                        "pending_push"
                    }
                    .to_owned(),
                    result: "compensated".to_owned(),
                    error_code: Some("hub_push_failed".to_owned()),
                    retryable: true,
                };
            }
            return ReportItem {
                policy_key: target.policy_key.clone(),
                policy_id: Some(policy_id),
                action: planned.action,
                expected_policy_version: target.expected_policy_version,
                actual_policy_version: planned.actual_policy_version,
                changed_fields: planned.changed_fields,
                broker_state: "prepared".to_owned(),
                local_reader_state: "orphan".to_owned(),
                hub_grant_state: "pending_push".to_owned(),
                result: "compensation_failed".to_owned(),
                error_code: Some("compensation_failed".to_owned()),
                retryable: true,
            };
        }
        return ReportItem {
            policy_key: target.policy_key.clone(),
            policy_id: Some(policy_id),
            action: planned.action,
            expected_policy_version: target.expected_policy_version,
            actual_policy_version: planned.actual_policy_version,
            changed_fields: planned.changed_fields,
            broker_state: "prepared".to_owned(),
            local_reader_state: "granted".to_owned(),
            hub_grant_state: "pending_push".to_owned(),
            result: "failed".to_owned(),
            error_code: Some("hub_push_failed".to_owned()),
            retryable: true,
        };
    }

    // Step 4: Activate policy on Broker via PUT /v1/catalogs/{id}/policies/{policy_id}.
    let set_meta = ctx
        .session
        .state()
        .set_by_name(&target.set_name)
        .expect("verified above");
    let set_id = format_uuid(&set_meta.id);
    let put_path = format!("/v1/catalogs/{}/policies/{policy_id}", ctx.catalog_id);
    let put_body = json!({
        "binding_id": target.binding_id,
        "policy_key": target.policy_key,
        "client_request_id": commit_req_id,
        "request_hash": req_hash,
        "expected_policy_version": target.expected_policy_version,
        "reader_fingerprint": prep.reader_fingerprint,
        "set_id": set_id,
        "set_name": target.set_name,
        "repository_owner_id": target.owner_id,
        "repository_id": target.repo_id,
        "job_workflow_ref": target.job_workflow_ref,
        "workflow_ref": target.workflow_ref,
        "ref": target.git_ref,
        "environment": target.environment,
        "event_name": target.event_name,
        "runner_environment": target.runner_environment,
        "allowed_keys": target.allowed_keys,
    });
    let put_bytes = serde_json::to_vec(&put_body).unwrap_or_default();

    let put_reply = ctx.client.request_signed(
        ctx.identity.identity(),
        "PUT",
        &put_path,
        "",
        &ctx.catalog_id,
        &put_bytes,
    );

    match put_reply {
        Ok(reply) if (200..300).contains(&reply.status) => {
            let committed_ver = serde_json::from_slice::<RemotePolicyView>(&reply.body)
                .map(|p| p.policy_version)
                .ok()
                .unwrap_or(target.expected_policy_version + 1);
            finalize_committed_add_or_update(
                ctx,
                journal,
                target,
                &policy_id,
                &planned.action,
                committed_ver,
                old_reader_fp.as_deref(),
                &prep.reader_fingerprint,
            )
        }
        Ok(reply) if (400..500).contains(&reply.status) => {
            let (err_code, _, _) = reply.parse_error();
            if err_code == "idempotency_conflict" {
                return ReportItem {
                    policy_key: target.policy_key.clone(),
                    policy_id: Some(policy_id),
                    action: planned.action,
                    expected_policy_version: target.expected_policy_version,
                    actual_policy_version: planned.actual_policy_version,
                    changed_fields: planned.changed_fields,
                    broker_state: planned.broker_state,
                    local_reader_state: "granted".to_owned(),
                    hub_grant_state: "synced".to_owned(),
                    result: "conflict".to_owned(),
                    error_code: Some(err_code),
                    retryable: false,
                };
            }
            // Confirm Broker did NOT commit before compensating newly added local Reader!
            match probe_commit_status(
                ctx,
                &commit_req_id,
                &policy_id,
                target.expected_policy_version,
                Some(&prep.reader_fingerprint),
                &req_hash,
            ) {
                CommitProbe::Committed { policy_version, .. } => finalize_committed_add_or_update(
                    ctx,
                    journal,
                    target,
                    &policy_id,
                    &planned.action,
                    policy_version.unwrap_or(target.expected_policy_version + 1),
                    old_reader_fp.as_deref(),
                    &prep.reader_fingerprint,
                ),
                CommitProbe::Uncertain => {
                    uncertain_item(target, Some(policy_id), planned, "broker_commit_uncertain")
                }
                CommitProbe::Absent => {
                    let is_conflict = matches!(
                        err_code.as_str(),
                        "version_conflict" | "policy_key_conflict" | "policy_tombstoned"
                    );
                    if entry.created_in_this_request
                        && compensate_local_reader(ctx, &prep.reader_fingerprint, &target.set_name)
                            .is_err()
                    {
                        return ReportItem {
                            policy_key: target.policy_key.clone(),
                            policy_id: Some(policy_id),
                            action: planned.action,
                            expected_policy_version: target.expected_policy_version,
                            actual_policy_version: planned.actual_policy_version,
                            changed_fields: planned.changed_fields,
                            broker_state: if old_reader_fp.is_some() {
                                "active"
                            } else {
                                "absent"
                            }
                            .to_owned(),
                            local_reader_state: "orphan".to_owned(),
                            hub_grant_state: "pending_push".to_owned(),
                            result: "compensation_failed".to_owned(),
                            error_code: Some("compensation_failed".to_owned()),
                            retryable: true,
                        };
                    }
                    let _ = journal.entries.remove(&target.policy_key);
                    let _ = save_journal(&ctx.journal_path, journal);
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: if old_reader_fp.is_some() {
                            Some(policy_id)
                        } else {
                            None
                        },
                        action: planned.action,
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: planned.actual_policy_version,
                        changed_fields: planned.changed_fields,
                        broker_state: if old_reader_fp.is_some() {
                            "active"
                        } else {
                            "absent"
                        }
                        .to_owned(),
                        local_reader_state: if old_reader_fp.is_some() {
                            "granted"
                        } else {
                            "absent"
                        }
                        .to_owned(),
                        hub_grant_state: if old_reader_fp.is_some() {
                            "synced"
                        } else {
                            "absent"
                        }
                        .to_owned(),
                        result: if is_conflict {
                            "conflict"
                        } else {
                            "compensated"
                        }
                        .to_owned(),
                        error_code: Some(err_code),
                        retryable: false,
                    }
                }
            }
        }
        Ok(_) | Err(_) => {
            // Transport failure or 5xx: lookup request/policy before touching any Reader!
            match probe_commit_status(
                ctx,
                &commit_req_id,
                &policy_id,
                target.expected_policy_version,
                Some(&prep.reader_fingerprint),
                &req_hash,
            ) {
                CommitProbe::Committed { policy_version, .. } => finalize_committed_add_or_update(
                    ctx,
                    journal,
                    target,
                    &policy_id,
                    &planned.action,
                    policy_version.unwrap_or(target.expected_policy_version + 1),
                    old_reader_fp.as_deref(),
                    &prep.reader_fingerprint,
                ),
                CommitProbe::Uncertain => {
                    uncertain_item(target, Some(policy_id), planned, "broker_commit_uncertain")
                }
                CommitProbe::Absent => {
                    if entry.created_in_this_request
                        && compensate_local_reader(ctx, &prep.reader_fingerprint, &target.set_name)
                            .is_err()
                    {
                        return ReportItem {
                            policy_key: target.policy_key.clone(),
                            policy_id: Some(policy_id),
                            action: planned.action,
                            expected_policy_version: target.expected_policy_version,
                            actual_policy_version: planned.actual_policy_version,
                            changed_fields: planned.changed_fields,
                            broker_state: if old_reader_fp.is_some() {
                                "active"
                            } else {
                                "absent"
                            }
                            .to_owned(),
                            local_reader_state: "orphan".to_owned(),
                            hub_grant_state: "pending_push".to_owned(),
                            result: "compensation_failed".to_owned(),
                            error_code: Some("compensation_failed".to_owned()),
                            retryable: true,
                        };
                    }
                    let _ = journal.entries.remove(&target.policy_key);
                    let _ = save_journal(&ctx.journal_path, journal);
                    ReportItem {
                        policy_key: target.policy_key.clone(),
                        policy_id: if old_reader_fp.is_some() {
                            Some(policy_id)
                        } else {
                            None
                        },
                        action: planned.action,
                        expected_policy_version: target.expected_policy_version,
                        actual_policy_version: planned.actual_policy_version,
                        changed_fields: planned.changed_fields,
                        broker_state: if old_reader_fp.is_some() {
                            "active"
                        } else {
                            "absent"
                        }
                        .to_owned(),
                        local_reader_state: if old_reader_fp.is_some() {
                            "granted"
                        } else {
                            "absent"
                        }
                        .to_owned(),
                        hub_grant_state: if old_reader_fp.is_some() {
                            "synced"
                        } else {
                            "absent"
                        }
                        .to_owned(),
                        result: "compensated".to_owned(),
                        error_code: Some("broker_put_failed_uncommitted".to_owned()),
                        retryable: true,
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_committed_add_or_update(
    ctx: &mut ReconcileCtx,
    journal: &mut ReconcileJournal,
    target: &ValidatedPolicy,
    policy_id: &str,
    action: &str,
    committed_ver: u64,
    old_reader_fp: Option<&str>,
    new_reader_fp: &str,
) -> ReportItem {
    let mut hub_synced = true;
    if let Some(old_fp) = old_reader_fp
        && old_fp != new_reader_fp
        && (revoke_local_reader(ctx, old_fp).is_err()
            || sync_catalog_to_hub(
                &ctx.session,
                &ctx.trust,
                ctx.identity.identity(),
                ctx.hub_origin.as_deref(),
            )
            .is_err())
    {
        hub_synced = false;
    }
    let _ = journal.entries.remove(&target.policy_key);
    let _ = save_journal(&ctx.journal_path, journal);
    ReportItem {
        policy_key: target.policy_key.clone(),
        policy_id: Some(policy_id.to_owned()),
        action: action.to_owned(),
        expected_policy_version: target.expected_policy_version,
        actual_policy_version: Some(committed_ver),
        changed_fields: Vec::new(),
        broker_state: "active".to_owned(),
        local_reader_state: "granted".to_owned(),
        hub_grant_state: if hub_synced { "synced" } else { "pending_push" }.to_owned(),
        result: "applied".to_owned(),
        error_code: None,
        retryable: false,
    }
}

#[allow(clippy::too_many_lines)]
fn execute_revoke(
    ctx: &mut ReconcileCtx,
    journal: &mut ReconcileJournal,
    target: &ValidatedPolicy,
    planned: ReportItem,
) -> ReportItem {
    let Some(policy_id) = planned.policy_id.clone() else {
        return ReportItem {
            result: "failed".to_owned(),
            error_code: Some("policy_not_found".to_owned()),
            retryable: false,
            ..planned
        };
    };
    let old_reader_fp = fetch_policy_reader_fp(ctx, Some(&policy_id));
    let req_hash = compute_mutation_request_hash("revoke", &ctx.catalog_id, &policy_id, target);
    let commit_req_id = if let Some(prev) = journal.entries.get(&target.policy_key)
        && prev.action == "revoke"
        && prev.policy_id == policy_id
        && prev.request_hash == req_hash
    {
        prev.commit_request_id.clone()
    } else {
        let crid = fresh_req_id("req");
        journal.entries.insert(
            target.policy_key.clone(),
            JournalEntry {
                commit_request_id: crid.clone(),
                prepare_request_id: format!("{crid}_prep"),
                policy_id: policy_id.clone(),
                policy_key: target.policy_key.clone(),
                action: "revoke".to_owned(),
                expected_policy_version: target.expected_policy_version,
                request_hash: req_hash.clone(),
                prepare_request_hash: String::new(),
                set_name: target.set_name.clone(),
                reader_fingerprint: old_reader_fp.clone(),
                created_in_this_request: false,
            },
        );
        let _ = save_journal(&ctx.journal_path, journal);
        crid
    };

    let del_path = format!("/v1/catalogs/{}/policies/{policy_id}", ctx.catalog_id);
    let query: String = form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "expected_policy_version",
            &target.expected_policy_version.to_string(),
        )
        .append_pair("client_request_id", &commit_req_id)
        .append_pair("request_hash", &req_hash)
        .finish();

    let reply = ctx.client.request_signed(
        ctx.identity.identity(),
        "DELETE",
        &del_path,
        &query,
        &ctx.catalog_id,
        &[],
    );

    let revoked_confirmed = match reply {
        Ok(r) if (200..300).contains(&r.status) => true,
        Ok(r) if (400..500).contains(&r.status) => {
            let (code, _, _) = r.parse_error();
            if code != "idempotency_conflict" {
                let _ = journal.entries.remove(&target.policy_key);
                let _ = save_journal(&ctx.journal_path, journal);
            }
            return ReportItem {
                broker_state: if code == "idempotency_conflict" {
                    "unknown".to_owned()
                } else {
                    planned.broker_state
                },
                result: if matches!(
                    code.as_str(),
                    "version_conflict" | "idempotency_conflict" | "policy_tombstoned"
                ) {
                    "conflict".to_owned()
                } else {
                    "failed".to_owned()
                },
                error_code: Some(code),
                retryable: false,
                ..planned
            };
        }
        Ok(_) | Err(_) => match probe_delete_status(ctx, &commit_req_id, &policy_id, &req_hash) {
            DeleteProbe::Revoked => true,
            DeleteProbe::StillActive => {
                return ReportItem {
                    result: "failed".to_owned(),
                    error_code: Some("broker_revoke_failed".to_owned()),
                    retryable: true,
                    ..planned
                };
            }
            DeleteProbe::Uncertain => {
                return uncertain_item(target, Some(policy_id), planned, "broker_revoke_uncertain");
            }
        },
    };

    if !revoked_confirmed {
        return uncertain_item(target, Some(policy_id), planned, "broker_revoke_uncertain");
    }

    let mut local_revoked = true;
    if let Some(ref fp) = old_reader_fp
        && revoke_local_reader(ctx, fp).is_err()
    {
        local_revoked = false;
    }
    let hub_synced = if local_revoked {
        sync_catalog_to_hub(
            &ctx.session,
            &ctx.trust,
            ctx.identity.identity(),
            ctx.hub_origin.as_deref(),
        )
        .is_ok()
    } else {
        false
    };
    let _ = journal.entries.remove(&target.policy_key);
    let _ = save_journal(&ctx.journal_path, journal);

    ReportItem {
        policy_key: target.policy_key.clone(),
        policy_id: Some(policy_id),
        action: "revoke".to_owned(),
        expected_policy_version: target.expected_policy_version,
        actual_policy_version: Some(target.expected_policy_version),
        changed_fields: Vec::new(),
        broker_state: "tombstoned".to_owned(),
        local_reader_state: if local_revoked { "absent" } else { "orphan" }.to_owned(),
        hub_grant_state: if local_revoked && hub_synced {
            "absent"
        } else {
            "pending_push"
        }
        .to_owned(),
        result: if local_revoked && hub_synced {
            "revoked".to_owned()
        } else {
            "failed".to_owned()
        },
        error_code: if local_revoked && hub_synced {
            None
        } else {
            Some("post_revoke_reader_sync_failed".to_owned())
        },
        retryable: !local_revoked || !hub_synced,
    }
}

enum PrepareFailure {
    IdempotencyConflict,
    Deterministic {
        status_code: String,
        message: String,
    },
    Uncertain,
}

fn run_idempotent_prepare(
    ctx: &ReconcileCtx,
    entry: &JournalEntry,
) -> Result<PrepareRespView, PrepareFailure> {
    let path = format!("/v1/catalogs/{}/policies/prepare", ctx.catalog_id);
    let body = serde_json::to_vec(&json!({
        "policy_id": entry.policy_id,
        "policy_key": entry.policy_key,
        "client_request_id": entry.prepare_request_id,
        "request_hash": entry.prepare_request_hash,
    }))
    .unwrap_or_default();

    let reply = ctx.client.request_signed(
        ctx.identity.identity(),
        "POST",
        &path,
        "",
        &ctx.catalog_id,
        &body,
    );
    match reply {
        Ok(r) if (200..300).contains(&r.status) => {
            serde_json::from_slice::<PrepareRespView>(&r.body)
                .map_err(|_| PrepareFailure::Uncertain)
        }
        Ok(r) if (400..500).contains(&r.status) => {
            let (code, msg, _) = r.parse_error();
            if code == "idempotency_conflict" {
                Err(PrepareFailure::IdempotencyConflict)
            } else {
                Err(PrepareFailure::Deterministic {
                    status_code: code,
                    message: msg,
                })
            }
        }
        Ok(_) | Err(_) => {
            // Post-prepare response loss: probe GET /requests/{prepare_request_id} cleanly.
            let lookup_path = format!(
                "/v1/catalogs/{}/requests/{}",
                ctx.catalog_id, entry.prepare_request_id
            );
            let Ok(lr) = ctx.client.request_signed(
                ctx.identity.identity(),
                "GET",
                &lookup_path,
                "",
                &ctx.catalog_id,
                &[],
            ) else {
                return Err(PrepareFailure::Uncertain);
            };
            if lr.status != 200 {
                return Err(PrepareFailure::Uncertain);
            }
            let Ok(parsed) = serde_json::from_slice::<RequestLookupView>(&lr.body) else {
                return Err(PrepareFailure::Uncertain);
            };
            if parsed.found && parsed.request_hash.as_deref() != Some(&entry.prepare_request_hash) {
                return Err(PrepareFailure::IdempotencyConflict);
            }
            if parsed.found && parsed.status.as_deref() == Some("prepared") {
                // Safe idempotent replay to retrieve public keys.
                let replayed_resp = ctx
                    .client
                    .request_signed(
                        ctx.identity.identity(),
                        "POST",
                        &path,
                        "",
                        &ctx.catalog_id,
                        &body,
                    )
                    .map_err(|_| PrepareFailure::Uncertain)?;
                if (200..300).contains(&replayed_resp.status) {
                    return serde_json::from_slice::<PrepareRespView>(&replayed_resp.body)
                        .map_err(|_| PrepareFailure::Uncertain);
                }
            }
            Err(PrepareFailure::Uncertain)
        }
    }
}

enum CommitProbe {
    Committed {
        policy_version: Option<u64>,
        reader_fingerprint: Option<String>,
    },
    Absent,
    Uncertain,
}

fn probe_commit_status(
    ctx: &ReconcileCtx,
    client_request_id: &str,
    policy_id: &str,
    expected_policy_version: u64,
    expected_reader_fp: Option<&str>,
    expected_request_hash: &str,
) -> CommitProbe {
    let req_path = format!(
        "/v1/catalogs/{}/requests/{client_request_id}",
        ctx.catalog_id
    );
    let Ok(req_reply) = ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &req_path,
        "",
        &ctx.catalog_id,
        &[],
    ) else {
        return CommitProbe::Uncertain;
    };
    if req_reply.status != 200 {
        return CommitProbe::Uncertain;
    }
    let Ok(req_view) = serde_json::from_slice::<RequestLookupView>(&req_reply.body) else {
        return CommitProbe::Uncertain;
    };
    if req_view.found {
        if req_view.request_hash.as_deref() != Some(expected_request_hash) {
            return CommitProbe::Uncertain;
        }
        if req_view.status.as_deref() == Some("committed") {
            return CommitProbe::Committed {
                policy_version: req_view.policy_version,
                reader_fingerprint: req_view.reader_fingerprint,
            };
        }
    }

    let pol_path = format!("/v1/catalogs/{}/policies/{policy_id}", ctx.catalog_id);
    let Ok(pol_reply) = ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &pol_path,
        "",
        &ctx.catalog_id,
        &[],
    ) else {
        return CommitProbe::Uncertain;
    };
    if pol_reply.status == 200 {
        let Ok(pv) = serde_json::from_slice::<RemotePolicyView>(&pol_reply.body) else {
            return CommitProbe::Uncertain;
        };
        if pv.policy_version <= expected_policy_version && !req_view.found {
            return CommitProbe::Absent;
        }
        if pv.policy_version > expected_policy_version
            && expected_reader_fp.is_some_and(|fp| fp == pv.reader_fingerprint)
        {
            return CommitProbe::Committed {
                policy_version: Some(pv.policy_version),
                reader_fingerprint: Some(pv.reader_fingerprint),
            };
        }
        if pv.policy_version > expected_policy_version
            && !req_view.found
            && expected_reader_fp.is_some_and(|fp| fp != pv.reader_fingerprint)
        {
            return CommitProbe::Absent;
        }
        return CommitProbe::Uncertain;
    }
    if pol_reply.status == 404 && !req_view.found {
        return CommitProbe::Absent;
    }
    CommitProbe::Uncertain
}

enum DeleteProbe {
    Revoked,
    StillActive,
    Uncertain,
}

fn probe_delete_status(
    ctx: &ReconcileCtx,
    client_request_id: &str,
    policy_id: &str,
    expected_request_hash: &str,
) -> DeleteProbe {
    let req_path = format!(
        "/v1/catalogs/{}/requests/{client_request_id}",
        ctx.catalog_id
    );
    let Ok(req_reply) = ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &req_path,
        "",
        &ctx.catalog_id,
        &[],
    ) else {
        return DeleteProbe::Uncertain;
    };
    if req_reply.status != 200 {
        return DeleteProbe::Uncertain;
    }
    let Ok(rv) = serde_json::from_slice::<RequestLookupView>(&req_reply.body) else {
        return DeleteProbe::Uncertain;
    };
    if rv.found {
        if rv.request_hash.as_deref() != Some(expected_request_hash) {
            return DeleteProbe::Uncertain;
        }
        if rv.status.as_deref() == Some("revoked") {
            return DeleteProbe::Revoked;
        }
    }
    let pol_path = format!("/v1/catalogs/{}/policies/{policy_id}", ctx.catalog_id);
    let Ok(pol_reply) = ctx.client.request_signed(
        ctx.identity.identity(),
        "GET",
        &pol_path,
        "",
        &ctx.catalog_id,
        &[],
    ) else {
        return DeleteProbe::Uncertain;
    };
    if pol_reply.status == 200 {
        DeleteProbe::StillActive
    } else {
        DeleteProbe::Uncertain
    }
}

fn uncertain_item(
    target: &ValidatedPolicy,
    policy_id: Option<String>,
    planned: ReportItem,
    code: &str,
) -> ReportItem {
    ReportItem {
        policy_key: target.policy_key.clone(),
        policy_id,
        action: planned.action,
        expected_policy_version: target.expected_policy_version,
        actual_policy_version: planned.actual_policy_version,
        changed_fields: planned.changed_fields,
        broker_state: "unknown".to_owned(),
        local_reader_state: planned.local_reader_state,
        hub_grant_state: planned.hub_grant_state,
        result: "uncertain".to_owned(),
        error_code: Some(code.to_owned()),
        retryable: true,
    }
}

fn fetch_policy_reader_fp(ctx: &ReconcileCtx, policy_id: Option<&str>) -> Option<String> {
    let pid = policy_id?;
    let path = format!("/v1/catalogs/{}/policies/{pid}", ctx.catalog_id);
    let reply = ctx
        .client
        .request_signed(
            ctx.identity.identity(),
            "GET",
            &path,
            "",
            &ctx.catalog_id,
            &[],
        )
        .ok()?;
    if reply.status != 200 {
        return None;
    }
    serde_json::from_slice::<RemotePolicyView>(&reply.body)
        .ok()
        .map(|p| p.reader_fingerprint)
}

fn revoke_local_reader(ctx: &mut ReconcileCtx, fp: &str) -> Result<(), String> {
    if ctx
        .session
        .state()
        .identities
        .get(fp)
        .is_some_and(|i| i.role.is_some())
    {
        ctx.session
            .identity_role(
                ctx.identity.identity(),
                fp,
                RoleChange::Removed,
                RotateOptions::default(),
            )
            .map(|_| ())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn compensate_local_reader(ctx: &mut ReconcileCtx, fp: &str, set_name: &str) -> Result<(), String> {
    let _ = set_name;
    revoke_local_reader(ctx, fp)?;
    sync_catalog_to_hub(
        &ctx.session,
        &ctx.trust,
        ctx.identity.identity(),
        ctx.hub_origin.as_deref(),
    )?;
    match check_hub_sync(
        &ctx.session,
        &ctx.trust,
        ctx.identity.identity(),
        ctx.hub_origin.as_deref(),
    ) {
        HubSyncCheck::InSync { .. } => Ok(()),
        _ => Err("post-compensation Hub sync verification failed".to_owned()),
    }
}

fn ensure_hub_synced_after_commit(ctx: &ReconcileCtx) -> bool {
    match check_hub_sync(
        &ctx.session,
        &ctx.trust,
        ctx.identity.identity(),
        ctx.hub_origin.as_deref(),
    ) {
        HubSyncCheck::InSync { .. } => true,
        HubSyncCheck::PendingPush { .. } => sync_catalog_to_hub(
            &ctx.session,
            &ctx.trust,
            ctx.identity.identity(),
            ctx.hub_origin.as_deref(),
        )
        .is_ok(),
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
fn run_3way_doctor(
    ctx: &mut ReconcileCtx,
    manifest: Option<&ValidatedManifest>,
    fix_orphans: bool,
) -> Result<ReconcileReport, String> {
    let snap = fetch_broker_snapshot(ctx)?;

    // Detect undeclared orphan Readers (`envs-broker:<policy_id>`) whose policy is confirmed absent or tombstoned.
    let active_fps: BTreeSet<&str> = snap
        .policies_by_id
        .values()
        .map(|p| p.reader_fingerprint.as_str())
        .collect();
    let local_broker_readers: Vec<(String, String)> = ctx
        .session
        .state()
        .identities
        .iter()
        .filter_map(|(fp, rec)| {
            if rec.role == Some(envs_core::op::Role::Reader)
                && !active_fps.contains(fp.as_str())
                && let Some(pid) = rec.label.strip_prefix("envs-broker:")
            {
                return Some((fp.clone(), pid.to_owned()));
            }
            None
        })
        .collect();

    let mut undeclared_orphans = Vec::new();
    let mut fixed_any = false;
    for (fp, pid) in local_broker_readers {
        let broker_state = if snap.tombstones.contains(&pid) {
            "tombstoned"
        } else if let Some(pr) = snap.prepared_by_id.get(&pid) {
            if pr.used { "absent" } else { "prepared" }
        } else {
            "absent"
        };
        let held_set = ctx
            .session
            .state()
            .sets
            .values()
            .find(|s| ctx.session.state().holds(&fp, &s.id))
            .map(|s| s.name.clone());
        let policy_key = snap
            .prepared_by_id
            .get(&pid)
            .and_then(|pr| pr.policy_key.clone());

        if fix_orphans && matches!(broker_state, "absent" | "tombstoned") {
            match revoke_local_reader(ctx, &fp) {
                Ok(()) => {
                    fixed_any = true;
                    undeclared_orphans.push(OrphanReportItem {
                        policy_id: pid,
                        policy_key,
                        reader_fingerprint: fp,
                        set_name: held_set,
                        broker_state: broker_state.to_owned(),
                        local_reader_state: "absent".to_owned(),
                        hub_grant_state: "pending_push".to_owned(),
                        result: "compensated".to_owned(),
                        error_code: None,
                        retryable: false,
                    });
                }
                Err(_) => {
                    undeclared_orphans.push(OrphanReportItem {
                        policy_id: pid,
                        policy_key,
                        reader_fingerprint: fp,
                        set_name: held_set,
                        broker_state: broker_state.to_owned(),
                        local_reader_state: "orphan".to_owned(),
                        hub_grant_state: "pending_push".to_owned(),
                        result: "compensation_failed".to_owned(),
                        error_code: Some("orphan_revoke_failed".to_owned()),
                        retryable: true,
                    });
                }
            }
        } else {
            undeclared_orphans.push(OrphanReportItem {
                policy_id: pid,
                policy_key,
                reader_fingerprint: fp,
                set_name: held_set,
                broker_state: broker_state.to_owned(),
                local_reader_state: "orphan".to_owned(),
                hub_grant_state: "unknown".to_owned(),
                result: "conflict".to_owned(),
                error_code: Some("orphan_reader_detected".to_owned()),
                retryable: false,
            });
        }
    }

    let hub_synced_fix = fixed_any
        && sync_catalog_to_hub(
            &ctx.session,
            &ctx.trust,
            ctx.identity.identity(),
            ctx.hub_origin.as_deref(),
        )
        .is_ok();
    let hub_check = check_hub_sync(
        &ctx.session,
        &ctx.trust,
        ctx.identity.identity(),
        ctx.hub_origin.as_deref(),
    );
    let hub_state_label = match hub_check {
        HubSyncCheck::InSync { .. } => "synced",
        HubSyncCheck::PendingPush { .. } => "pending_push",
        _ => "unknown",
    };
    for o in &mut undeclared_orphans {
        if o.result == "compensated" {
            if hub_synced_fix {
                "absent".clone_into(&mut o.hub_grant_state);
            } else {
                "compensation_failed".clone_into(&mut o.result);
                o.error_code = Some("hub_push_failed".to_owned());
                o.retryable = true;
            }
        } else if o.result == "conflict" {
            hub_state_label.clone_into(&mut o.hub_grant_state);
        }
    }

    let (items, plan_hash) = if let Some(m) = manifest {
        let planned = compute_plan_report(ctx, m, DOCTOR_SCHEMA)?;
        (planned.items, planned.plan_hash)
    } else {
        let mut derived = Vec::new();
        for rem in snap.policies_by_id.values() {
            let (ls, hs) = hub_grant_state_for_reader(
                &ctx.session,
                &hub_check,
                Some(&rem.reader_fingerprint),
                &rem.set_name,
            );
            let ok = ls == "granted" && hs == "synced";
            derived.push(ReportItem {
                policy_key: rem.policy_key.clone().unwrap_or_else(|| {
                    format!("{}:{}:{}", ctx.catalog_id, rem.policy_id, rem.set_name)
                }),
                policy_id: Some(rem.policy_id.clone()),
                action: "noop".to_owned(),
                expected_policy_version: rem.policy_version,
                actual_policy_version: Some(rem.policy_version),
                changed_fields: Vec::new(),
                broker_state: "active".to_owned(),
                local_reader_state: ls,
                hub_grant_state: hs,
                result: if ok { "noop" } else { "conflict" }.to_owned(),
                error_code: if ok {
                    None
                } else {
                    Some("three_way_parity_drift".to_owned())
                },
                retryable: !ok,
            });
        }
        let ph = compute_plan_hash(&ctx.catalog_id, &derived);
        (derived, ph)
    };

    let summary = summarize_items(&items, Some(&undeclared_orphans));
    Ok(ReconcileReport {
        schema_version: DOCTOR_SCHEMA,
        catalog_id: ctx.catalog_id.clone(),
        catalog_head_seq: ctx.session.state().head_seq(),
        plan_hash,
        summary,
        items,
        undeclared_orphans: Some(undeclared_orphans),
    })
}

fn summarize_items(
    items: &[ReportItem],
    undeclared_orphans: Option<&[OrphanReportItem]>,
) -> ReportSummary {
    let mut s = ReportSummary {
        total: items.len(),
        add: 0,
        update: 0,
        revoke: 0,
        noop: 0,
        conflict: 0,
        uncertain: 0,
        failed: 0,
        orphan_readers: 0,
        unsynced_policies: 0,
    };
    for i in items {
        match i.action.as_str() {
            "add" => s.add += 1,
            "update" => s.update += 1,
            "revoke" => s.revoke += 1,
            "noop" => s.noop += 1,
            _ => {}
        }
        match i.result.as_str() {
            "conflict" => s.conflict += 1,
            "uncertain" => s.uncertain += 1,
            "failed" | "compensation_failed" => s.failed += 1,
            _ => {}
        }
        if i.local_reader_state == "orphan" {
            s.orphan_readers += 1;
        }
        if matches!(i.hub_grant_state.as_str(), "pending_push" | "unknown")
            && i.broker_state == "active"
        {
            s.unsynced_policies += 1;
        }
    }
    if let Some(orphans) = undeclared_orphans {
        s.orphan_readers += orphans
            .iter()
            .filter(|o| o.local_reader_state == "orphan")
            .count();
        s.failed += orphans
            .iter()
            .filter(|o| matches!(o.result.as_str(), "failed" | "compensation_failed"))
            .count();
        s.unsynced_policies += orphans
            .iter()
            .filter(|o| o.hub_grant_state == "pending_push")
            .count();
    }
    s
}

fn emit_report(
    report: &ReconcileReport,
    json_mode: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), ()> {
    let encoded = if json_mode {
        serde_json::to_string(report)
    } else {
        serde_json::to_string_pretty(report)
    };
    match encoded {
        Ok(text) => {
            if writeln!(out, "{text}").is_err() {
                return Err(());
            }
            Ok(())
        }
        Err(e) => {
            let _ = writeln!(err, "envs: failed encoding broker JSON report: {e}");
            Err(())
        }
    }
}

fn fresh_req_id(prefix: &str) -> String {
    let id = uuid_v7().unwrap_or_else(|_| {
        let b: [u8; 16] = random::bytes().unwrap_or([0; 16]);
        b
    });
    format!("{prefix}-{}", format_uuid(&id))
}

fn load_journal(path: &Path) -> Result<ReconcileJournal, String> {
    let Some(parent) = path.parent() else {
        return Err("invalid journal path".to_owned());
    };
    match fs::symlink_metadata(parent) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() || open_to_others(&m) => {
            return Err("broker-reconcile journal dir must not be a symlink or shared".to_owned());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReconcileJournal::default());
        }
        Err(e) => return Err(format!("cannot stat journal dir: {e}")),
    }
    let lmeta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReconcileJournal::default());
        }
        Err(e) => return Err(format!("cannot stat journal file: {e}")),
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() || open_to_others(&lmeta) {
        return Err("broker-reconcile journal file must be private regular file".to_owned());
    }
    let file = File::open(path).map_err(|e| format!("cannot open journal: {e}"))?;
    let fmeta = file.metadata().map_err(|e| format!("stat journal: {e}"))?;
    if !same_regular_file(&lmeta, &fmeta) {
        return Err("journal file changed while opening".to_owned());
    }
    let mut buf = Vec::new();
    file.take(u64::try_from(MAX_JOURNAL_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read journal: {e}"))?;
    if buf.len() > MAX_JOURNAL_BYTES {
        return Err("broker-reconcile journal exceeds size cap".to_owned());
    }
    serde_json::from_slice(&buf).map_err(|e| format!("corrupt broker-reconcile journal: {e}"))
}

fn save_journal(path: &Path, journal: &ReconcileJournal) -> Result<(), String> {
    let parent = path.parent().ok_or("invalid journal path")?;
    if fs::symlink_metadata(parent).is_err() {
        let mut db = DirBuilder::new();
        db.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(parent)
            .map_err(|e| format!("cannot create journal dir: {e}"))?;
    }
    let meta = fs::symlink_metadata(parent).map_err(|e| format!("stat journal dir: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() || open_to_others(&meta) {
        return Err("journal dir must be private directory".to_owned());
    }
    let nonce: [u8; 8] = random::bytes().map_err(|e| format!("rng failed: {e}"))?;
    let tmp = parent.join(format!(".journal.tmp-{}", hex_lower(&nonce)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let bytes = serde_json::to_vec_pretty(journal).map_err(|e| e.to_string())?;
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("create temp journal: {e}"))?;
    if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp journal: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("replace journal: {e}")
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, DirBuilder};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use envs_core::op::{Hash, Role};
    use envs_crypto::Key32;
    use envs_crypto::hex::lower as hex_lower;
    use envs_crypto::identity::Identity;
    use envs_crypto::v5::entry_hash;
    use envs_server::protocol::decode_lower_hex_fixed;
    use envs_server::{HubKeyring, ServerConfig};
    use envs_store::hub_trust::{HubPinRecord, HubReceiptState, PinnedHubKey};
    use envs_store::{Catalog, PutOptions, Session, TrustStore};
    use serde_json::{Value, json};
    use url::form_urlencoded;
    use zeroize::Zeroizing;

    use super::{ReconcileJournal, read_and_validate_manifest, save_journal};
    use crate::args::{self, Env};
    use crate::hub_client::format_uuid;
    use crate::state::StateDir;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "envs-cli-reconcile-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut db = DirBuilder::new();
        db.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(&dir).unwrap();
        dir
    }

    #[derive(Default)]
    #[allow(clippy::struct_excessive_bools)]
    struct MockServerState {
        hub_entries: Vec<(u64, Hash)>,
        fail_hub_append: bool,
        fail_next_prepared_readers: bool,
        fail_next_prepare_transport: bool,
        drop_prepare_response_after_commit: bool,
        fail_next_put_transport: bool,
        drop_put_response_after_commit: bool,
        fail_next_delete_transport: bool,
        fail_next_request_lookup: bool,
        force_409_idempotency_conflict: bool,
        prepared: BTreeMap<String, Value>,
        policies: BTreeMap<String, Value>,
        tombstones: BTreeSet<String>,
        requests: BTreeMap<String, Value>,
        prepare_calls: usize,
        put_calls: usize,
        delete_calls: usize,
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_mock_servers(
        catalog_id: String,
        genesis_hash: Hash,
        initial_head_hash: Hash,
    ) -> (String, String, Arc<Mutex<MockServerState>>, Arc<AtomicBool>) {
        let hub_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let hub_addr = hub_listener.local_addr().unwrap();
        let hub_origin = format!("http://{hub_addr}");

        let broker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let broker_addr = broker_listener.local_addr().unwrap();
        let broker_origin = format!("http://{broker_addr}");

        let hub_seed = Key32::from_bytes([7u8; 32]);
        let keyring = HubKeyring::from_config(&ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            data_root: std::path::PathBuf::from("/tmp"),
            hub_id: "mock-hub".to_owned(),
            hub_origin: hub_origin.clone(),
            hub_authority: ServerConfig::authority_from_origin(&hub_origin).unwrap(),
            hub_key_id: "k1".to_owned(),
            hub_ed25519_seed: hub_seed,
            previous_key: None,
            max_request_bytes: envs_server::config::DEFAULT_MAX_REQUEST_BYTES,
            allowed_genesis_signers: BTreeSet::new(),
            internal_refresh_secret: None,
            nonce_cache_capacity: envs_server::config::DEFAULT_NONCE_CACHE_CAPACITY,
            worker_threads: 2,
            clock_skew_secs: 60,
        })
        .unwrap();

        let state = Arc::new(Mutex::new(MockServerState {
            hub_entries: vec![(1, initial_head_hash)],
            ..MockServerState::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let hub_state = Arc::clone(&state);
        let hub_stop = Arc::clone(&stop);
        let hub_cat = catalog_id.clone();
        let hub_keyring = Arc::new(keyring);
        let kr_copy = Arc::clone(&hub_keyring);
        thread::spawn(move || {
            hub_listener.set_nonblocking(true).ok();
            while !hub_stop.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = hub_listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let (method, path, body) = read_http_req(&mut stream);
                    let mut st = hub_state.lock().unwrap();
                    if method == "GET" && path == format!("/v2/catalogs/{hub_cat}/head") {
                        let (seq, hash) = *st.hub_entries.last().unwrap();
                        let receipt = kr_copy
                            .sign_now(&hub_cat, &genesis_hash, seq, &hash)
                            .unwrap();
                        let resp = serde_json::to_vec(&json!({
                            "head_seq": seq,
                            "head_hash": hex_lower(&hash),
                            "receipt": receipt,
                        }))
                        .unwrap();
                        write_http_resp(&mut stream, 200, &resp);
                    } else if method == "POST" && path == format!("/v2/catalogs/{hub_cat}/entries")
                    {
                        if st.fail_hub_append {
                            let err =
                                br#"{"error":"hub_unavailable","message":"simulated hub failure"}"#;
                            write_http_resp(&mut stream, 503, err);
                            continue;
                        }
                        let v: Value = serde_json::from_slice(&body).unwrap();
                        for ent in v["entries"].as_array().unwrap() {
                            let raw_e = B64.decode(ent["entry_b64"].as_str().unwrap()).unwrap();
                            let sig: [u8; 64] =
                                decode_lower_hex_fixed(ent["signature"].as_str().unwrap()).unwrap();
                            let eh = entry_hash(&raw_e, &sig);
                            let next_seq = st.hub_entries.last().unwrap().0 + 1;
                            st.hub_entries.push((next_seq, eh));
                        }
                        let (seq, hash) = *st.hub_entries.last().unwrap();
                        let receipt = kr_copy
                            .sign_now(&hub_cat, &genesis_hash, seq, &hash)
                            .unwrap();
                        let resp = serde_json::to_vec(&json!({
                            "head_seq": seq,
                            "head_hash": hex_lower(&hash),
                            "receipt": receipt,
                        }))
                        .unwrap();
                        write_http_resp(&mut stream, 200, &resp);
                    } else {
                        write_http_resp(&mut stream, 404, b"{}");
                    }
                } else {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        });

        let br_state = Arc::clone(&state);
        let br_stop = Arc::clone(&stop);
        let br_cat = catalog_id;
        thread::spawn(move || {
            broker_listener.set_nonblocking(true).ok();
            while !br_stop.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = broker_listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let (method, full_path, body) = read_http_req(&mut stream);
                    let (path, query) = full_path.split_once('?').unwrap_or((&full_path, ""));
                    let mut st = br_state.lock().unwrap();
                    let base = format!("/v1/catalogs/{br_cat}");
                    if method == "GET" && path == format!("{base}/policies") {
                        let list: Vec<Value> = st.policies.values().cloned().collect();
                        let tombs: Vec<Value> = st
                            .tombstones
                            .iter()
                            .map(|pid| json!({ "policy_id": pid, "revoked_at": "2026-12-21T00:00:00.000Z", "revoked_by_fp": "owner" }))
                            .collect();
                        let resp = serde_json::to_vec(&json!({
                            "policies": list,
                            "tombstones": tombs,
                        }))
                        .unwrap();
                        write_http_resp(&mut stream, 200, &resp);
                    } else if method == "GET" && path == format!("{base}/prepared-readers") {
                        if st.fail_next_prepared_readers {
                            st.fail_next_prepared_readers = false;
                            write_http_resp(
                                &mut stream,
                                503,
                                b"{\"error\":\"unavailable\",\"message\":\"prepared-readers down\"}",
                            );
                            continue;
                        }
                        let list: Vec<Value> = st.prepared.values().cloned().collect();
                        let resp =
                            serde_json::to_vec(&json!({ "prepared_readers": list })).unwrap();
                        write_http_resp(&mut stream, 200, &resp);
                    } else if method == "GET"
                        && let Some(req_id) = path.strip_prefix(&format!("{base}/requests/"))
                    {
                        if st.fail_next_request_lookup {
                            st.fail_next_request_lookup = false;
                            write_http_resp(
                                &mut stream,
                                503,
                                b"{\"error\":\"unavailable\",\"message\":\"down\"}",
                            );
                            continue;
                        }
                        let resp = if let Some(rec) = st.requests.get(req_id) {
                            let mut obj = rec.clone();
                            obj["found"] = Value::Bool(true);
                            serde_json::to_vec(&obj).unwrap()
                        } else {
                            serde_json::to_vec(
                                &json!({ "found": false, "client_request_id": req_id }),
                            )
                            .unwrap()
                        };
                        write_http_resp(&mut stream, 200, &resp);
                    } else if method == "POST" && path == format!("{base}/policies/prepare") {
                        if st.fail_next_prepare_transport {
                            st.fail_next_prepare_transport = false;
                            write_http_resp(
                                &mut stream,
                                502,
                                b"{\"error\":\"bad_gateway\",\"message\":\"lost\"}",
                            );
                            continue;
                        }
                        st.prepare_calls += 1;
                        let v: Value = serde_json::from_slice(&body).unwrap();
                        let req_id = v["client_request_id"].as_str().unwrap().to_owned();
                        let req_hash = v["request_hash"].as_str().unwrap().to_owned();
                        if let Some(prev) = st.requests.get(&req_id) {
                            if prev["request_hash"].as_str() != Some(&req_hash) {
                                write_http_resp(&mut stream, 409, b"{\"error\":\"idempotency_conflict\",\"message\":\"conflict\"}");
                                continue;
                            }
                            let pr = st
                                .prepared
                                .get(v["policy_id"].as_str().unwrap())
                                .unwrap()
                                .clone();
                            let resp = serde_json::to_vec(&json!({
                                "policy_id": pr["policy_id"],
                                "reader_fingerprint": pr["reader_fingerprint"],
                                "reader_x25519_hex": pr["reader_x25519_hex"],
                                "reader_ed25519_hex": pr["reader_ed25519_hex"],
                            }))
                            .unwrap();
                            write_http_resp(&mut stream, 200, &resp);
                            continue;
                        }
                        let pid = v["policy_id"].as_str().unwrap().to_owned();
                        let reader = Identity::generate().unwrap();
                        let rfp = reader.fingerprint();
                        let rx = envs_crypto::hex::lower(&reader.x25519_public());
                        let re = envs_crypto::hex::lower(&reader.ed25519_public());
                        st.prepared.insert(
                            pid.clone(),
                            json!({
                                "policy_id": pid,
                                "policy_key": v["policy_key"],
                                "reader_fingerprint": rfp,
                                "reader_x25519_hex": rx,
                                "reader_ed25519_hex": re,
                                "used": false,
                            }),
                        );
                        st.requests.insert(
                            req_id.clone(),
                            json!({
                                "client_request_id": req_id,
                                "status": "prepared",
                                "action": "prepare",
                                "policy_id": pid,
                                "policy_key": v["policy_key"],
                                "policy_version": null,
                                "reader_fingerprint": rfp,
                                "request_hash": req_hash,
                            }),
                        );
                        let drop_resp = st.drop_prepare_response_after_commit;
                        st.drop_prepare_response_after_commit = false;
                        if drop_resp {
                            drop(stream);
                            continue;
                        }
                        let resp = serde_json::to_vec(&json!({
                            "policy_id": pid,
                            "reader_fingerprint": rfp,
                            "reader_x25519_hex": rx,
                            "reader_ed25519_hex": re,
                        }))
                        .unwrap();
                        write_http_resp(&mut stream, 200, &resp);
                    } else if let Some(pid) = path
                        .strip_prefix(&format!("{base}/policies/"))
                        .and_then(|s| s.strip_suffix("/adopt"))
                        && method == "POST"
                    {
                        let v: Value = serde_json::from_slice(&body).unwrap();
                        let Some(cur) = st.policies.get(pid).cloned() else {
                            write_http_resp(
                                &mut stream,
                                404,
                                b"{\"error\":\"policy_not_found\",\"message\":\"not found\"}",
                            );
                            continue;
                        };
                        if !cur["binding_id"].is_null() || !cur["policy_key"].is_null() {
                            write_http_resp(
                                &mut stream,
                                409,
                                b"{\"error\":\"policy_already_adopted\",\"message\":\"already adopted\"}",
                            );
                            continue;
                        }
                        if cur["policy_version"].as_u64() != v["expected_policy_version"].as_u64() {
                            write_http_resp(
                                &mut stream,
                                409,
                                b"{\"error\":\"version_conflict\",\"message\":\"stale\"}",
                            );
                            continue;
                        }
                        let new_pk = v["policy_key"].as_str().unwrap_or("");
                        if st
                            .policies
                            .values()
                            .any(|p| p["policy_key"].as_str() == Some(new_pk))
                        {
                            write_http_resp(
                                &mut stream,
                                409,
                                b"{\"error\":\"policy_key_conflict\",\"message\":\"duplicate policy_key\"}",
                            );
                            continue;
                        }
                        let mut cur_keys: Vec<String> = cur["allowed_keys"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect();
                        cur_keys.sort();
                        let mut req_keys: Vec<String> = v["allowed_keys"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect();
                        req_keys.sort();
                        let same = cur["set_id"] == v["set_id"]
                            && cur["set_name"] == v["set_name"]
                            && cur["repository_owner_id"] == v["repository_owner_id"]
                            && cur["repository_id"] == v["repository_id"]
                            && cur["job_workflow_ref"] == v["job_workflow_ref"]
                            && cur["workflow_ref"] == v["workflow_ref"]
                            && cur["ref"] == v["ref"]
                            && cur["environment"] == v["environment"]
                            && cur["event_name"] == v["event_name"]
                            && cur["runner_environment"] == v["runner_environment"]
                            && cur_keys == req_keys;
                        if !same {
                            write_http_resp(
                                &mut stream,
                                409,
                                b"{\"error\":\"policy_mismatch\",\"message\":\"mismatch\"}",
                            );
                            continue;
                        }
                        let mut updated = cur;
                        updated["binding_id"] = v["binding_id"].clone();
                        updated["policy_key"] = v["policy_key"].clone();
                        st.policies.insert(pid.to_owned(), updated.clone());
                        write_http_resp(&mut stream, 200, &serde_json::to_vec(&updated).unwrap());
                    } else if let Some(pid) = path.strip_prefix(&format!("{base}/policies/")) {
                        if method == "GET" {
                            if let Some(pol) = st.policies.get(pid) {
                                write_http_resp(
                                    &mut stream,
                                    200,
                                    &serde_json::to_vec(pol).unwrap(),
                                );
                            } else {
                                write_http_resp(
                                    &mut stream,
                                    404,
                                    b"{\"error\":\"policy_not_found\",\"message\":\"not found\"}",
                                );
                            }
                        } else if method == "PUT" {
                            if st.force_409_idempotency_conflict {
                                st.force_409_idempotency_conflict = false;
                                write_http_resp(&mut stream, 409, b"{\"error\":\"idempotency_conflict\",\"message\":\"conflict\"}");
                                continue;
                            }
                            if st.fail_next_put_transport {
                                st.fail_next_put_transport = false;
                                write_http_resp(&mut stream, 502, b"{\"error\":\"bad_gateway\",\"message\":\"down before commit\"}");
                                continue;
                            }
                            st.put_calls += 1;
                            let v: Value = serde_json::from_slice(&body).unwrap();
                            let req_id = v["client_request_id"].as_str().unwrap().to_owned();
                            let req_hash = v["request_hash"].as_str().unwrap().to_owned();
                            if let Some(prev) = st.requests.get(&req_id) {
                                if prev["request_hash"].as_str() != Some(&req_hash) {
                                    write_http_resp(&mut stream, 409, b"{\"error\":\"idempotency_conflict\",\"message\":\"conflict\"}");
                                    continue;
                                }
                                if prev["status"].as_str() == Some("committed") {
                                    let pol = st.policies.get(pid).unwrap().clone();
                                    write_http_resp(
                                        &mut stream,
                                        200,
                                        &serde_json::to_vec(&pol).unwrap(),
                                    );
                                    continue;
                                }
                            }
                            let exp_ver = v["expected_policy_version"].as_u64().unwrap();
                            let cur_ver = st
                                .policies
                                .get(pid)
                                .and_then(|p| p["policy_version"].as_u64())
                                .unwrap_or(0);
                            if exp_ver != cur_ver {
                                write_http_resp(
                                    &mut stream,
                                    409,
                                    b"{\"error\":\"version_conflict\",\"message\":\"stale\"}",
                                );
                                continue;
                            }
                            let next_ver = cur_ver + 1;
                            let pol = json!({
                                "catalog_id": br_cat,
                                "policy_id": pid,
                                "binding_id": v["binding_id"],
                                "policy_key": v["policy_key"],
                                "policy_version": next_ver,
                                "policy_hash": "sha256:abc",
                                "set_id": v["set_id"],
                                "set_name": v["set_name"],
                                "reader_fingerprint": v["reader_fingerprint"],
                                "repository_owner_id": v["repository_owner_id"],
                                "repository_id": v["repository_id"],
                                "job_workflow_ref": v["job_workflow_ref"],
                                "workflow_ref": v["workflow_ref"],
                                "ref": v["ref"],
                                "environment": v["environment"],
                                "event_name": v["event_name"],
                                "runner_environment": v["runner_environment"],
                                "allowed_keys": v["allowed_keys"],
                            });
                            if let Some(pr) = st.prepared.get_mut(pid) {
                                pr["used"] = Value::Bool(true);
                            }
                            st.policies.insert(pid.to_owned(), pol.clone());
                            st.requests.insert(
                                req_id.clone(),
                                json!({
                                    "client_request_id": req_id,
                                    "status": "committed",
                                    "action": if cur_ver == 0 { "add" } else { "update" },
                                    "policy_id": pid,
                                    "policy_key": v["policy_key"],
                                    "policy_version": next_ver,
                                    "reader_fingerprint": v["reader_fingerprint"],
                                    "request_hash": req_hash,
                                }),
                            );
                            let drop_resp = st.drop_put_response_after_commit;
                            st.drop_put_response_after_commit = false;
                            if drop_resp {
                                drop(stream);
                                continue;
                            }
                            write_http_resp(&mut stream, 200, &serde_json::to_vec(&pol).unwrap());
                        } else if method == "DELETE" {
                            if st.force_409_idempotency_conflict {
                                st.force_409_idempotency_conflict = false;
                                write_http_resp(
                                    &mut stream,
                                    409,
                                    b"{\"error\":\"idempotency_conflict\",\"message\":\"conflict\"}",
                                );
                                continue;
                            }
                            if st.fail_next_delete_transport {
                                st.fail_next_delete_transport = false;
                                write_http_resp(
                                    &mut stream,
                                    502,
                                    b"{\"error\":\"bad_gateway\",\"message\":\"lost delete\"}",
                                );
                                continue;
                            }
                            st.delete_calls += 1;
                            let params: BTreeMap<String, String> =
                                form_urlencoded::parse(query.as_bytes())
                                    .into_owned()
                                    .collect();
                            let exp = params
                                .get("expected_policy_version")
                                .unwrap()
                                .parse::<u64>()
                                .unwrap();
                            let cur = st
                                .policies
                                .get(pid)
                                .and_then(|p| p["policy_version"].as_u64());
                            if cur != Some(exp) {
                                write_http_resp(
                                    &mut stream,
                                    409,
                                    b"{\"error\":\"version_conflict\",\"message\":\"stale\"}",
                                );
                                continue;
                            }
                            let removed = st.policies.remove(pid).unwrap();
                            st.tombstones.insert(pid.to_owned());
                            if let Some(req_id) = params.get("client_request_id") {
                                st.requests.insert(
                                    req_id.clone(),
                                    json!({
                                        "client_request_id": req_id,
                                        "status": "revoked",
                                        "action": "revoke",
                                        "policy_id": pid,
                                        "policy_key": removed["policy_key"],
                                        "policy_version": exp,
                                        "reader_fingerprint": removed["reader_fingerprint"],
                                        "request_hash": params.get("request_hash").cloned().unwrap_or_default(),
                                    }),
                                );
                            }
                            let resp = serde_json::to_vec(&json!({
                                "revoked": true,
                                "policy_id": pid,
                                "policy_version": exp,
                            }))
                            .unwrap();
                            write_http_resp(&mut stream, 200, &resp);
                        } else {
                            write_http_resp(&mut stream, 405, b"{}");
                        }
                    } else {
                        write_http_resp(&mut stream, 404, b"{}");
                    }
                } else {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        });

        let state_dir_pin = (hub_origin.clone(), broker_origin, hub_keyring);
        // Attach hub_pin setup helper via return values
        let _ = &state_dir_pin.2;
        // Write hub key hex into initial message via helper below
        (state_dir_pin.0, state_dir_pin.1, state, stop)
    }

    fn seed_hub_pin(trust: &TrustStore, session: &Session, hub_origin: &str) {
        let hub_seed = Key32::from_bytes([7u8; 32]);
        let keyring = HubKeyring::from_config(&ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            data_root: std::path::PathBuf::from("/tmp"),
            hub_id: "mock-hub".to_owned(),
            hub_origin: hub_origin.to_owned(),
            hub_authority: ServerConfig::authority_from_origin(hub_origin).unwrap(),
            hub_key_id: "k1".to_owned(),
            hub_ed25519_seed: hub_seed,
            previous_key: None,
            max_request_bytes: envs_server::config::DEFAULT_MAX_REQUEST_BYTES,
            allowed_genesis_signers: BTreeSet::new(),
            internal_refresh_secret: None,
            nonce_cache_capacity: envs_server::config::DEFAULT_NONCE_CACHE_CAPACITY,
            worker_threads: 2,
            clock_skew_secs: 60,
        })
        .unwrap();
        trust
            .save_hub_pin(&HubPinRecord {
                genesis_hash: session.state().genesis_hash,
                catalog_id: session.state().catalog_id,
                hub_id: "mock-hub".to_owned(),
                hub_origin: hub_origin.to_owned(),
                active_key: PinnedHubKey {
                    key_id: "k1".to_owned(),
                    ed25519_pubkey: keyring.public_key(),
                    not_after: None,
                },
                overlap_key: None,
                last_receipt: Some(HubReceiptState {
                    head_seq: session.state().head_seq(),
                    head_hash: session.state().head_hash(),
                    issued_at_ms: 1,
                }),
            })
            .unwrap();
    }

    fn read_http_req(stream: &mut std::net::TcpStream) -> (String, String, Vec<u8>) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut first = String::new();
        let _ = reader.read_line(&mut first);
        let parts: Vec<&str> = first.trim_end().split(' ').collect();
        let method = parts.first().copied().unwrap_or("GET").to_owned();
        let path = parts.get(1).copied().unwrap_or("/").to_owned();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            let _ = reader.read_exact(&mut body);
        }
        (method, path, body)
    }

    fn write_http_resp(stream: &mut std::net::TcpStream, status: u16, body: &[u8]) {
        let hdr = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    fn run_cli(env: &Env, args: &[&str]) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut input = &b""[..];
        let code = args::run(
            args.iter().map(|s| (*s).to_owned()),
            env,
            &mut input,
            &mut out,
            &mut err,
        );
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn manifest_validation_rejects_bad_inputs_and_supports_toml() {
        let root = temp_dir("manifest");
        let cat = "01950000-0000-7000-8000-000000000111";

        let toml_path = root.join("m.toml");
        fs::write(
            &toml_path,
            format!(
                "schema_version = \"envs.broker.policy-manifest.v1\"\n\
                 catalog_id = \"{cat}\"\n\n\
                 [[policies]]\n\
                 binding_id = \"ci-deploy-prod\"\n\
                 state = \"present\"\n\
                 expected_policy_version = 0\n\
                 owner_id = \"92999679\"\n\
                 repo_id = \"1495618857\"\n\
                 workflow_ref = \"modootoday/hub.ws.root/.github/workflows/deploy.yml@refs/heads/main\"\n\
                 job_workflow_ref = \"modootoday/x.ws.github/.github/workflows/deploy-reusable.yml@38e381f78b7a0863e939a979696ba836a949a1d8\"\n\
                 git_ref = \"refs/heads/main\"\n\
                 event_name = \"workflow_dispatch\"\n\
                 runner_environment = \"self-hosted\"\n\
                 set_name = \"ci-readonly-npm\"\n\
                 allowed_keys = [\"Z_KEY\", \"A_KEY\"]\n"
            ),
        )
        .unwrap();
        let parsed = read_and_validate_manifest(Some(toml_path.to_str().unwrap())).unwrap();
        assert_eq!(parsed.policies[0].allowed_keys, vec!["A_KEY", "Z_KEY"]);
        assert_eq!(
            parsed.policies[0].policy_key,
            format!("{cat}:92999679:1495618857:ci-deploy-prod:ci-readonly-npm")
        );

        let bad_cases = [
            // Colon in binding_id forbidden
            json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": cat,
                "policies": [{
                    "binding_id": "ci:bad",
                    "state": "present",
                    "expected_policy_version": 0,
                    "owner_id": "1",
                    "repo_id": "2",
                    "workflow_ref": "a/b/.github/workflows/ci.yml@refs/heads/main",
                    "job_workflow_ref": "a/b/.github/workflows/ci.yml@refs/heads/main",
                    "git_ref": "refs/heads/main",
                    "event_name": "push",
                    "runner_environment": "self-hosted",
                    "set_name": "alpha",
                    "allowed_keys": ["K1"]
                }]
            }),
            // PR event forbidden
            json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": cat,
                "policies": [{
                    "binding_id": "ok-id",
                    "state": "present",
                    "expected_policy_version": 0,
                    "owner_id": "1",
                    "repo_id": "2",
                    "workflow_ref": "a/b/.github/workflows/ci.yml@refs/heads/main",
                    "job_workflow_ref": "a/b/.github/workflows/ci.yml@refs/heads/main",
                    "git_ref": "refs/heads/main",
                    "event_name": "pull_request",
                    "runner_environment": "self-hosted",
                    "set_name": "alpha",
                    "allowed_keys": ["K1"]
                }]
            }),
            // Unpinned reusable workflow forbidden
            json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": cat,
                "policies": [{
                    "binding_id": "ok-id",
                    "state": "present",
                    "expected_policy_version": 0,
                    "owner_id": "1",
                    "repo_id": "2",
                    "workflow_ref": "a/b/.github/workflows/ci.yml@refs/heads/main",
                    "job_workflow_ref": "a/org/.github/workflows/reusable.yml@refs/heads/main",
                    "git_ref": "refs/heads/main",
                    "event_name": "push",
                    "runner_environment": "self-hosted",
                    "set_name": "alpha",
                    "allowed_keys": ["K1"]
                }]
            }),
        ];
        for (i, bad) in bad_cases.iter().enumerate() {
            let p = root.join(format!("bad-{i}.json"));
            fs::write(&p, serde_json::to_vec(bad).unwrap()).unwrap();
            assert!(
                read_and_validate_manifest(Some(p.to_str().unwrap())).is_err(),
                "expected bad case {i} to fail"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn e2e_p0_reconcile_idempotency_recovery_conflicts_and_doctor() {
        let root = temp_dir("e2e");
        let state_dir = root.join("state");
        #[allow(unused_mut)]
        let mut db = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(&state_dir).unwrap();

        let owner = Identity::generate().unwrap();
        let id_path = root.join("owner.json");
        let plain_bytes = envs_crypto::identity_file::encode_plain(&owner);
        envs_crypto::identity_file::save(&id_path, &plain_bytes, true).unwrap();

        let cat_path = root.join("catalog.v5.sqlite");
        let trust = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut session = Session::create(&cat_path, &owner, "owner", trust).unwrap();
        session
            .set_create(&owner, "ci-alpha", &[owner.fingerprint().as_str()])
            .unwrap();
        let sentinel = "SECRET_SYNTHETIC_VALUE_MUST_NEVER_LEAK_777";
        session
            .version_put(
                &owner,
                "ci-alpha",
                "SYNTH_K1",
                sentinel.as_bytes(),
                &PutOptions::default(),
            )
            .unwrap();
        // Pre-existing healthy Reader on another set that MUST stay preserved on any failure!
        session
            .set_create(&owner, "untouched-set", &[owner.fingerprint().as_str()])
            .unwrap();
        let existing_reader = Identity::generate().unwrap();
        let existing_fp = session
            .identity_add(
                &owner,
                &existing_reader.x25519_public(),
                &existing_reader.ed25519_public(),
                Role::Reader,
                "healthy-preexisting",
            )
            .unwrap();
        session
            .set_grant(&owner, "untouched-set", &existing_fp)
            .unwrap();

        let catalog_id = format_uuid(&session.state().catalog_id);
        let genesis_hash = session.state().genesis_hash;
        let head_hash = session.state().head_hash();
        let head_seq = session.state().head_seq();

        let (hub_origin, broker_origin, srv_state, stop) =
            spawn_mock_servers(catalog_id.clone(), genesis_hash, head_hash);
        {
            let mut st = srv_state.lock().unwrap();
            st.hub_entries = (1..=head_seq)
                .map(|s| (s, session.state().hash_at(s).unwrap()))
                .collect();
        }
        let trust2 = TrustStore::new(&state_dir.join("trust")).unwrap();
        seed_hub_pin(&trust2, &session, &hub_origin);

        let env = Env {
            state_dir: StateDir::Found(state_dir.clone()),
            ..Env::default()
        };

        let make_manifest = |state: &str, exp_ver: u64, keys: &[&str]| {
            json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": catalog_id,
                "policies": [{
                    "binding_id": "ci-alpha-run",
                    "state": state,
                    "expected_policy_version": exp_ver,
                    "owner_id": "92999679",
                    "repo_id": "1495618857",
                    "workflow_ref": "modootoday/hub.ws.root/.github/workflows/ci.yml@refs/heads/main",
                    "job_workflow_ref": "modootoday/hub.ws.root/.github/workflows/ci.yml@refs/heads/main",
                    "git_ref": "refs/heads/main",
                    "event_name": "push",
                    "environment": null,
                    "runner_environment": "self-hosted",
                    "set_name": "ci-alpha",
                    "allowed_keys": keys,
                }]
            })
        };
        let manifest_path = root.join("manifest.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&make_manifest("present", 0, &["SYNTH_K1"])).unwrap(),
        )
        .unwrap();

        let common_flags = [
            "--file",
            manifest_path.to_str().unwrap(),
            "--catalog",
            cat_path.to_str().unwrap(),
            "--identity",
            id_path.to_str().unwrap(),
            "--broker",
            &broker_origin,
            "--force-plain",
            "--json",
        ];

        // 1. hub_push_failed compensates ONLY new Reader while preserving pre-existing healthy Reader
        srv_state.lock().unwrap().fail_hub_append = true;
        let (code, out, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(!out.contains(sentinel));
        let rep: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(rep["items"][0]["result"], "compensated");
        assert_eq!(rep["items"][0]["error_code"], "hub_push_failed");
        assert_eq!(rep["items"][0]["local_reader_state"], "absent");
        let check_cat = Catalog::open(&cat_path).unwrap();
        let check_rows = check_cat.rows().unwrap();
        let replayed = envs_store::replay(&session.state().catalog_id, &check_rows).unwrap();
        assert_eq!(replayed.role_of(&existing_fp), Some(Role::Reader));
        srv_state.lock().unwrap().fail_hub_append = false;

        // 2. Plan (read-only) + wrong plan-hash refusal (0 writes)
        let (code, plan_out, _) = run_cli(
            &env,
            &[&["broker", "policy", "plan"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let plan_json: Value = serde_json::from_str(&plan_out).unwrap();
        let valid_plan_hash = plan_json["plan_hash"].as_str().unwrap().to_owned();
        assert_eq!(plan_json["summary"]["add"], 1);
        let bad_ph = format!("sha256:{}", "0".repeat(64));
        let (code, mismatch_out, _) = run_cli(
            &env,
            &[
                &["broker", "policy", "apply", "--plan-hash", &bad_ph],
                &common_flags[..],
            ]
            .concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(
            serde_json::from_str::<Value>(&mismatch_out).unwrap()["items"][0]["error_code"],
            "plan_hash_mismatch"
        );

        // 3. Simulated prepare transport loss + lookup outage -> HALT (uncertain, 0 writes)
        {
            let mut st = srv_state.lock().unwrap();
            st.fail_next_prepare_transport = true;
            st.fail_next_request_lookup = true;
        }
        let (code, unc_prep_out, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        let unc_prep_json: Value = serde_json::from_str(&unc_prep_out).unwrap();
        assert_eq!(unc_prep_json["items"][0]["result"], "uncertain");
        assert_eq!(
            unc_prep_json["items"][0]["error_code"],
            "broker_prepare_uncertain"
        );
        assert_eq!(srv_state.lock().unwrap().prepare_calls, 1); // first call before transport fail wasn't counted

        // 4. Post-prepare response dropped AFTER prepare saved -> retry recovers idempotently & commits PUT,
        //    plus drop PUT response AFTER commit -> retry recovers via GET /requests/{id} with 0 duplicates!
        {
            let mut st = srv_state.lock().unwrap();
            st.drop_prepare_response_after_commit = true;
            st.drop_put_response_after_commit = true;
        }
        let (code, out_apply, err_apply) = run_cli(
            &env,
            &[
                &["broker", "policy", "apply", "--plan-hash", &valid_plan_hash],
                &common_flags[..],
            ]
            .concat(),
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={err_apply} stdout={out_apply}"
        );
        assert!(!out_apply.contains(sentinel));
        let app_json: Value = serde_json::from_str(&out_apply).unwrap();
        assert_eq!(app_json["items"][0]["action"], "add");
        assert_eq!(app_json["items"][0]["result"], "applied");
        assert_eq!(app_json["items"][0]["actual_policy_version"], 1);
        assert_eq!(app_json["items"][0]["hub_grant_state"], "synced");
        let issued_pid = app_json["items"][0]["policy_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(srv_state.lock().unwrap().policies.len(), 1);

        // 5. PUT transport failure WITH lookup unavailable -> HALT (broker_commit_uncertain, 0 auto-revoke!)
        fs::write(
            &manifest_path,
            serde_json::to_vec(&make_manifest("present", 1, &["SYNTH_K1", "SYNTH_K2"])).unwrap(),
        )
        .unwrap();
        {
            let mut st = srv_state.lock().unwrap();
            st.fail_next_put_transport = true;
            st.fail_next_request_lookup = true;
        }
        let (code, unc_put_out, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        let unc_put_json: Value = serde_json::from_str(&unc_put_out).unwrap();
        assert_eq!(unc_put_json["items"][0]["result"], "uncertain");
        assert_eq!(unc_put_json["items"][0]["broker_state"], "unknown");
        // Policy v1 MUST still be active on Broker (zero auto-revoke)
        assert_eq!(srv_state.lock().unwrap().policies.len(), 1);

        // 6. Retry same update manifest -> succeeds cleanly via journal & rotates Reader to v2!
        let (code, upd_out, upd_err) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={upd_err} stdout={upd_out}");
        let upd_json: Value = serde_json::from_str(&upd_out).unwrap();
        assert_eq!(upd_json["items"][0]["action"], "update");
        assert_eq!(upd_json["items"][0]["result"], "applied");
        assert_eq!(upd_json["items"][0]["actual_policy_version"], 2);
        assert_eq!(upd_json["items"][0]["policy_id"], issued_pid);

        // 7. Re-run apply with expected_policy_version=2 -> noop (0 mutations)
        fs::write(
            &manifest_path,
            serde_json::to_vec(&make_manifest("present", 2, &["SYNTH_K1", "SYNTH_K2"])).unwrap(),
        )
        .unwrap();
        let put_before = srv_state.lock().unwrap().put_calls;
        let (code, noop_out, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let noop_json: Value = serde_json::from_str(&noop_out).unwrap();
        assert_eq!(noop_json["items"][0]["action"], "noop");
        assert_eq!(noop_json["items"][0]["result"], "noop");
        assert_eq!(srv_state.lock().unwrap().put_calls, put_before);

        // 8. Seed an undeclared orphan envs-broker:* Reader locally -> doctor detects & --fix-orphans cleans it ONLY
        let trust3 = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut s_orphan = Session::open(&cat_path, trust3, None).unwrap();
        let orphan_id = Identity::generate().unwrap();
        let orphan_policy_id = "01950000-0000-7000-8000-000000000999";
        let orphan_fp = s_orphan
            .identity_add(
                &owner,
                &orphan_id.x25519_public(),
                &orphan_id.ed25519_public(),
                Role::Reader,
                &format!("envs-broker:{orphan_policy_id}"),
            )
            .unwrap();
        s_orphan.set_grant(&owner, "ci-alpha", &orphan_fp).unwrap();
        drop(s_orphan);

        let (code, doc_out, _) =
            run_cli(&env, &[&["broker", "doctor"], &common_flags[..]].concat());
        assert_eq!(code, ExitCode::FAILURE);
        let doc_json: Value = serde_json::from_str(&doc_out).unwrap();
        assert_eq!(
            doc_json["undeclared_orphans"][0]["reader_fingerprint"],
            orphan_fp
        );
        assert_eq!(doc_json["undeclared_orphans"][0]["broker_state"], "absent");

        let (code, fix_out, fix_err) = run_cli(
            &env,
            &[&["broker", "doctor", "--fix-orphans"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={fix_err} stdout={fix_out}");
        let fix_json: Value = serde_json::from_str(&fix_out).unwrap();
        assert_eq!(fix_json["summary"]["orphan_readers"], 0);
        assert_eq!(fix_json["undeclared_orphans"][0]["result"], "compensated");

        // 9. Explicit state="absent" with stale expected_policy_version=1 -> conflict (0 deletes)
        fs::write(
            &manifest_path,
            serde_json::to_vec(&make_manifest("absent", 1, &["SYNTH_K1", "SYNTH_K2"])).unwrap(),
        )
        .unwrap();
        let del_before = srv_state.lock().unwrap().delete_calls;
        let (code, stale_del_out, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(
            serde_json::from_str::<Value>(&stale_del_out).unwrap()["items"][0]["result"],
            "conflict"
        );
        assert_eq!(srv_state.lock().unwrap().delete_calls, del_before);

        // 10. Explicit state="absent" with matching expected_policy_version=2 -> revoked + tombstoned
        fs::write(
            &manifest_path,
            serde_json::to_vec(&make_manifest("absent", 2, &["SYNTH_K1", "SYNTH_K2"])).unwrap(),
        )
        .unwrap();
        let (code, rev_out, rev_err) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={rev_err} stdout={rev_out}");
        let rev_json: Value = serde_json::from_str(&rev_out).unwrap();
        assert_eq!(rev_json["items"][0]["action"], "revoke");
        assert_eq!(rev_json["items"][0]["result"], "revoked");
        assert_eq!(rev_json["items"][0]["actual_policy_version"], 2);
        assert_eq!(rev_json["items"][0]["broker_state"], "tombstoned");
        assert_eq!(rev_json["items"][0]["local_reader_state"], "absent");
        assert_eq!(rev_json["items"][0]["hub_grant_state"], "absent");

        // 11. Additional hardening coverage:
        // (a) /prepared-readers failure fails closed on doctor --fix-orphans without touching Readers
        {
            let mut st = srv_state.lock().unwrap();
            st.fail_next_prepared_readers = true;
        }
        let (code, _, prep_err) = run_cli(
            &env,
            &[&["broker", "doctor", "--fix-orphans"], &common_flags[..]].concat(),
        );
        assert_eq!(
            code,
            ExitCode::FAILURE,
            "expected fail-closed on /prepared-readers outage: {prep_err}"
        );

        // (b) 409 idempotency_conflict on PUT preserves journal entry & exits 1
        fs::write(
            &manifest_path,
            serde_json::to_vec(&make_manifest("present", 0, &["SYNTH_K1"])).unwrap(),
        )
        .unwrap();
        {
            let mut st = srv_state.lock().unwrap();
            st.force_409_idempotency_conflict = true;
        }
        let (code, c409_out, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        let c409_json: Value = serde_json::from_str(&c409_out).unwrap();
        assert_eq!(c409_json["items"][0]["result"], "conflict");
        assert_eq!(c409_json["items"][0]["error_code"], "idempotency_conflict");
        let journal_file = state_dir
            .join("broker-reconcile")
            .join(format!("{catalog_id}.json"));
        let j_raw = fs::read_to_string(&journal_file).unwrap();
        assert!(
            j_raw.contains("ci-alpha-run"),
            "409 must retain journal: {j_raw}"
        );

        // (c) Re-create v1 then test revoke transport + lookup outage -> broker_revoke_uncertain,
        //     and doctor --fix-orphans failing hub append -> compensation_failed + exit 1
        let key_re = format!("{catalog_id}:92999679:1495618857:ci-alpha-run:ci-alpha");
        let mut cur_j: ReconcileJournal = serde_json::from_str(&j_raw).unwrap();
        cur_j.entries.remove(&key_re);
        save_journal(&journal_file, &cur_j).unwrap();
        let (code, readd_out, readd_err) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={readd_err} stdout={readd_out}"
        );

        fs::write(
            &manifest_path,
            serde_json::to_vec(&make_manifest("absent", 1, &["SYNTH_K1"])).unwrap(),
        )
        .unwrap();
        {
            let mut st = srv_state.lock().unwrap();
            st.fail_next_delete_transport = true;
            st.fail_next_request_lookup = true;
        }
        let (code, rev_unc_out, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        let rev_unc_json: Value = serde_json::from_str(&rev_unc_out).unwrap();
        assert_eq!(rev_unc_json["items"][0]["result"], "uncertain");
        assert_eq!(
            rev_unc_json["items"][0]["error_code"],
            "broker_revoke_uncertain"
        );

        // Orphan + hub outage during --fix-orphans -> compensation_failed + exit 1
        let (code, _, _) = run_cli(
            &env,
            &[&["broker", "policy", "apply"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let trust4 = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut s_orf2 = Session::open(&cat_path, trust4, None).unwrap();
        let orf2 = Identity::generate().unwrap();
        let orf2_fp = s_orf2
            .identity_add(
                &owner,
                &orf2.x25519_public(),
                &orf2.ed25519_public(),
                Role::Reader,
                "envs-broker:01950000-0000-7000-8000-000000000777",
            )
            .unwrap();
        s_orf2.set_grant(&owner, "ci-alpha", &orf2_fp).unwrap();
        drop(s_orf2);
        {
            let mut st = srv_state.lock().unwrap();
            st.fail_hub_append = true;
        }
        let (code, fix_fail_out, _) = run_cli(
            &env,
            &[&["broker", "doctor", "--fix-orphans"], &common_flags[..]].concat(),
        );
        assert_eq!(code, ExitCode::FAILURE);
        let fix_fail_json: Value = serde_json::from_str(&fix_fail_out).unwrap();
        assert_eq!(
            fix_fail_json["undeclared_orphans"][0]["result"],
            "compensation_failed"
        );
        assert_eq!(
            fix_fail_json["undeclared_orphans"][0]["error_code"],
            "hub_push_failed"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = Zeroizing::new(sentinel.to_owned());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v1_policy_adopt_preserves_id_reader_and_passes_plan_doctor() {
        let root = temp_dir("adopt");
        let state_dir = root.join("state");
        let mut sdb = DirBuilder::new();
        sdb.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            sdb.mode(0o700);
        }
        sdb.create(&state_dir).unwrap();
        let cat_path = root.join("catalog.sqlite");
        let key_path = root.join("owner.key");

        let owner = Identity::generate().unwrap();
        let key_bytes = envs_crypto::identity_file::encode_plain(&owner);
        envs_crypto::identity_file::save(&key_path, &key_bytes, true).unwrap();

        let trust = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut session = Session::create(&cat_path, &owner, "root", trust).unwrap();
        session.set_create(&owner, "ci-scan", &[]).unwrap();
        session.set_create(&owner, "ci-promo", &[]).unwrap();
        session
            .version_put(
                &owner,
                "ci-scan",
                "SCAN_TOKEN",
                b"SYNTH_SCAN_VAL",
                &PutOptions::default(),
            )
            .unwrap();
        session
            .version_put(
                &owner,
                "ci-promo",
                "PROMO_TOKEN",
                b"SYNTH_PROMO_VAL",
                &PutOptions::default(),
            )
            .unwrap();

        let r1 = Identity::generate().unwrap();
        let r2 = Identity::generate().unwrap();
        let r1_fp = session
            .identity_add(
                &owner,
                &r1.x25519_public(),
                &r1.ed25519_public(),
                Role::Reader,
                "v1-reader-scan",
            )
            .unwrap();
        let r2_fp = session
            .identity_add(
                &owner,
                &r2.x25519_public(),
                &r2.ed25519_public(),
                Role::Reader,
                "v1-reader-promo",
            )
            .unwrap();
        session.set_grant(&owner, "ci-scan", &r1_fp).unwrap();
        session.set_grant(&owner, "ci-promo", &r2_fp).unwrap();

        let catalog_id = format_uuid(&session.state().catalog_id);
        let genesis_hash = session.state().genesis_hash;
        let head_hash = session.state().head_hash();
        let head_seq = session.state().head_seq();
        let set_scan_id = format_uuid(&session.state().set_by_name("ci-scan").unwrap().id);
        let set_promo_id = format_uuid(&session.state().set_by_name("ci-promo").unwrap().id);

        let (hub_origin, broker_origin, srv_state, stop) =
            spawn_mock_servers(catalog_id.clone(), genesis_hash, head_hash);
        let trust_re = TrustStore::new(&state_dir.join("trust")).unwrap();
        seed_hub_pin(&trust_re, &session, &hub_origin);
        drop(session);

        let pid1 = "01950000-0000-7000-8000-00000000aa01";
        let pid2 = "01950000-0000-7000-8000-00000000aa02";
        {
            let mut st = srv_state.lock().unwrap();
            st.hub_entries = vec![(head_seq, head_hash)];
            st.policies.insert(
                pid1.to_owned(),
                json!({
                    "catalog_id": catalog_id,
                    "policy_id": pid1,
                    "binding_id": null,
                    "policy_key": null,
                    "policy_version": 1,
                    "policy_hash": "sha256:v1scan",
                    "set_id": set_scan_id,
                    "set_name": "ci-scan",
                    "reader_fingerprint": r1_fp,
                    "repository_owner_id": "92999679",
                    "repository_id": "1001",
                    "job_workflow_ref": "modootoday/x.ws.github/.github/workflows/scan.yml@refs/heads/main",
                    "workflow_ref": "modootoday/x.ws.github/.github/workflows/scan.yml@refs/heads/main",
                    "ref": "refs/heads/main",
                    "environment": null,
                    "event_name": "workflow_dispatch",
                    "runner_environment": "self-hosted",
                    "allowed_keys": ["SCAN_TOKEN"],
                }),
            );
            st.policies.insert(
                pid2.to_owned(),
                json!({
                    "catalog_id": catalog_id,
                    "policy_id": pid2,
                    "binding_id": null,
                    "policy_key": null,
                    "policy_version": 1,
                    "policy_hash": "sha256:v1promo",
                    "set_id": set_promo_id,
                    "set_name": "ci-promo",
                    "reader_fingerprint": r2_fp,
                    "repository_owner_id": "92999679",
                    "repository_id": "1002",
                    "job_workflow_ref": "modootoday/x.module.promotion/.github/workflows/promo.yml@refs/heads/main",
                    "workflow_ref": "modootoday/x.module.promotion/.github/workflows/promo.yml@refs/heads/main",
                    "ref": "refs/heads/main",
                    "environment": "production",
                    "event_name": "workflow_dispatch",
                    "runner_environment": "self-hosted",
                    "allowed_keys": ["PROMO_TOKEN"],
                }),
            );
        }

        let manifest_path = root.join("manifest.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": catalog_id,
                "policies": [
                    {
                        "binding_id": "ev08-scanner",
                        "state": "present",
                        "expected_policy_version": 1,
                        "owner_id": "92999679",
                        "repo_id": "1001",
                        "workflow_ref": "modootoday/x.ws.github/.github/workflows/scan.yml@refs/heads/main",
                        "job_workflow_ref": "modootoday/x.ws.github/.github/workflows/scan.yml@refs/heads/main",
                        "git_ref": "refs/heads/main",
                        "event_name": "workflow_dispatch",
                        "environment": null,
                        "runner_environment": "self-hosted",
                        "set_name": "ci-scan",
                        "allowed_keys": ["SCAN_TOKEN"]
                    },
                    {
                        "binding_id": "ev08-promotion",
                        "state": "present",
                        "expected_policy_version": 1,
                        "owner_id": "92999679",
                        "repo_id": "1002",
                        "workflow_ref": "modootoday/x.module.promotion/.github/workflows/promo.yml@refs/heads/main",
                        "job_workflow_ref": "modootoday/x.module.promotion/.github/workflows/promo.yml@refs/heads/main",
                        "git_ref": "refs/heads/main",
                        "event_name": "workflow_dispatch",
                        "environment": "production",
                        "runner_environment": "self-hosted",
                        "set_name": "ci-promo",
                        "allowed_keys": ["PROMO_TOKEN"]
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let env = Env {
            kek: crate::args::Kek::Unset,
            terminal: None,
            state_dir: StateDir::Found(state_dir),
            keychain: None,
            catalog: Some(cat_path.display().to_string()),
            identity: Some(key_path.display().to_string()),
            hub_bearer_token: crate::args::BearerTokenEnv::Unset,
            actions_id_token_request_url: None,
            actions_id_token_request_token: crate::args::BearerTokenEnv::Unset,
            broker_origin: Some(broker_origin),
        };
        let m_str = manifest_path.display().to_string();

        // 1. Before adoption, both plan and doctor fail with 2 add/version_conflict, 0 orphan readers.
        let (code, pre_plan, pre_plan_err) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "plan",
                "--file",
                &m_str,
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        let pre_plan_j: Value = serde_json::from_str(&pre_plan)
            .unwrap_or_else(|e| panic!("bad json `{pre_plan}` stderr=`{pre_plan_err}`: {e}"));
        assert_eq!(pre_plan_j["summary"]["add"], 2);
        assert_eq!(pre_plan_j["summary"]["conflict"], 2);

        let (code, pre_doc, _) = run_cli(
            &env,
            &[
                "broker",
                "doctor",
                "--file",
                &m_str,
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        let pre_doc_j: Value = serde_json::from_str(&pre_doc).unwrap();
        assert_eq!(pre_doc_j["summary"]["conflict"], 2);
        assert_eq!(pre_doc_j["summary"]["orphan_readers"], 0);

        // 2. Mismatched manifest field MUST fail closed with policy_mismatch and 0 writes.
        let bad_manifest = root.join("bad-manifest.json");
        fs::write(
            &bad_manifest,
            serde_json::to_vec(&json!({
                "schema_version": "envs.broker.policy-manifest.v1",
                "catalog_id": catalog_id,
                "policies": [{
                    "binding_id": "ev08-scanner",
                    "state": "present",
                    "expected_policy_version": 1,
                    "owner_id": "92999679",
                    "repo_id": "1001",
                    "workflow_ref": "modootoday/x.ws.github/.github/workflows/scan.yml@refs/heads/main",
                    "job_workflow_ref": "modootoday/x.ws.github/.github/workflows/scan.yml@refs/heads/main",
                    "git_ref": "refs/heads/main",
                    "event_name": "workflow_dispatch",
                    "environment": null,
                    "runner_environment": "self-hosted",
                    "set_name": "ci-scan",
                    "allowed_keys": ["SCAN_TOKEN", "EXTRA_FORBIDDEN"]
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let bad_str = bad_manifest.display().to_string();
        let (code, bad_out, _) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "adopt",
                "--file",
                &bad_str,
                "--policy-id",
                pid1,
                "--binding-id",
                "ev08-scanner",
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        let bad_j: Value = serde_json::from_str(&bad_out).unwrap();
        assert_eq!(bad_j["items"][0]["error_code"], "policy_mismatch");

        // 3. Dry-run passes cleanly without modifying state.
        let adopt_arg1 = format!("ev08-scanner={pid1}");
        let adopt_arg2 = format!("ev08-promotion={pid2}");
        let (code, dry_out, dry_err) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "adopt",
                "--file",
                &m_str,
                "--adopt",
                &adopt_arg1,
                "--adopt",
                &adopt_arg2,
                "--dry-run",
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={dry_err} out={dry_out}");
        let dry_j: Value = serde_json::from_str(&dry_out).unwrap();
        assert_eq!(dry_j["summary"]["planned"], 2);
        assert_eq!(dry_j["summary"]["adopted"], 0);

        // 4. Real adopt attaches binding_id + policy_key while preserving policy_id, reader, and version=1.
        let (code, adopt_out, adopt_err) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "adopt",
                "--file",
                &m_str,
                "--adopt",
                &adopt_arg1,
                "--adopt",
                &adopt_arg2,
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={adopt_err} out={adopt_out}"
        );
        let adopt_j: Value = serde_json::from_str(&adopt_out).unwrap();
        assert_eq!(adopt_j["summary"]["adopted"], 2);
        assert_eq!(adopt_j["summary"]["conflict"], 0);
        assert_eq!(adopt_j["items"][0]["policy_id"], pid1);
        assert_eq!(adopt_j["items"][0]["actual_policy_version"], 1);
        assert_eq!(adopt_j["items"][0]["reader_fingerprint"], r1_fp);
        assert_eq!(adopt_j["items"][1]["policy_id"], pid2);
        assert_eq!(adopt_j["items"][1]["actual_policy_version"], 1);
        assert_eq!(adopt_j["items"][1]["reader_fingerprint"], r2_fp);
        assert_eq!(srv_state.lock().unwrap().prepare_calls, 0);
        assert_eq!(srv_state.lock().unwrap().put_calls, 0);

        // 5. Re-running adopt fails closed with policy_already_adopted.
        let (code, readopt_out, _) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "adopt",
                "--file",
                &m_str,
                "--adopt",
                &adopt_arg1,
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(code, ExitCode::FAILURE);
        let readopt_j: Value = serde_json::from_str(&readopt_out).unwrap();
        assert_eq!(
            readopt_j["items"][0]["error_code"],
            "policy_already_adopted"
        );

        // 6. Post-adoption: BOTH plan and doctor --file return exit 0, noop 2, conflict/orphan/unsynced 0!
        let (code, post_plan, post_plan_err) = run_cli(
            &env,
            &[
                "broker",
                "policy",
                "plan",
                "--file",
                &m_str,
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={post_plan_err} out={post_plan}"
        );
        let post_plan_j: Value = serde_json::from_str(&post_plan).unwrap();
        assert_eq!(post_plan_j["summary"]["noop"], 2);
        assert_eq!(post_plan_j["summary"]["conflict"], 0);
        assert_eq!(post_plan_j["summary"]["orphan_readers"], 0);
        assert_eq!(post_plan_j["summary"]["unsynced_policies"], 0);

        let (code, post_doc, post_doc_err) = run_cli(
            &env,
            &[
                "broker",
                "doctor",
                "--file",
                &m_str,
                "--hub-origin",
                &hub_origin,
                "--json",
            ],
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={post_doc_err} out={post_doc}"
        );
        let post_doc_j: Value = serde_json::from_str(&post_doc).unwrap();
        assert_eq!(post_doc_j["summary"]["noop"], 2);
        assert_eq!(post_doc_j["summary"]["conflict"], 0);
        assert_eq!(post_doc_j["summary"]["orphan_readers"], 0);
        assert_eq!(post_doc_j["summary"]["unsynced_policies"], 0);

        stop.store(true, Ordering::Relaxed);
        let _ = fs::remove_dir_all(&root);
    }
}
