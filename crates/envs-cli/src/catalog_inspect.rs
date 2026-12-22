//! Read-only non-secret catalog metadata inspector: `envs catalog inspect --json`.

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use envs_core::op::{Role, State};
use envs_core::rules::valid_set_name;
use envs_store::read::{aliases, open_version};
use envs_store::{CatalogState, Keys, PushLedger, Session, Unlock};
use serde::Serialize;

use crate::args::Env;
use crate::catalog::{
    CommonOpts, consume_common_flag, load_optional_profile, open_session, open_trust_store,
    report_read_error, report_store_error, resolve_catalog_path, unlock_resolved_identity,
};
use crate::hub_client::format_uuid;
use crate::hub_cmd::{HubSyncCheck, check_hub_sync};
use crate::state::StateDir;

pub const USAGE: &str = "Usage: envs catalog inspect [--set <name>] [--json] [common]\n";

#[derive(Debug, Default)]
struct InspectArgs {
    common: CommonOpts,
    json_mode: bool,
}

#[derive(Debug, Serialize)]
struct HubInspect {
    origin: Option<String>,
    sync_state: String,
    remote_head_seq: Option<u64>,
}

#[derive(Debug, Serialize)]
struct KeyInspect {
    name: String,
    version: u64,
    enabled: bool,
    expires_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct SetInspect {
    set_id: String,
    set_name: String,
    key_count: usize,
    keys: Vec<KeyInspect>,
    granted_fingerprints: Vec<String>,
}

#[derive(Debug, Serialize)]
struct MemberInspect {
    fingerprint: String,
    role: String,
    label: String,
    active: bool,
}

#[derive(Debug, Serialize)]
struct PushTargetInspect {
    target_id: String,
    connector_name: String,
    scope: String,
    key_count: usize,
    last_pushed_at: String,
}

#[derive(Debug, Serialize)]
struct CatalogInspectReport {
    schema_version: &'static str,
    catalog_id: String,
    head_seq: u64,
    hub: HubInspect,
    sets: Vec<SetInspect>,
    members: Vec<MemberInspect>,
    push_targets: Vec<PushTargetInspect>,
}

pub fn run(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(sub) = args.next() else {
        let _ = writeln!(err, "envs: missing catalog subcommand\n{USAGE}");
        return ExitCode::from(2);
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => {
            let _ = write!(out, "{USAGE}");
            ExitCode::SUCCESS
        }
        "inspect" => run_inspect(args, env, input, out, err),
        other => {
            let _ = writeln!(
                err,
                "envs: unknown catalog subcommand `{}`\n{USAGE}",
                other.escape_debug()
            );
            ExitCode::from(2)
        }
    }
}

fn parse_inspect(mut args: impl Iterator<Item = String>) -> Result<InspectArgs, String> {
    let mut out = InspectArgs::default();
    while let Some(arg) = args.next() {
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--json" => out.json_mode = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if let Some(ref set) = out.common.set
        && !valid_set_name(set)
    {
        return Err("invalid set name".to_owned());
    }
    Ok(out)
}

fn run_inspect(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_inspect(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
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
    let key = match unlock_resolved_identity(&parsed.common, env, &profile, input, err) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let trust = match open_trust_store(env, err) {
        Ok(t) => t,
        Err(code) => return code,
    };
    if let Some(ref filter_set) = parsed.common.set
        && session.state().set_by_name(filter_set).is_none()
    {
        let _ = writeln!(
            err,
            "envs: unknown set `{}` in catalog",
            filter_set.escape_debug()
        );
        return ExitCode::FAILURE;
    }

    let report = match build_inspect_report(
        &session,
        &trust,
        env,
        key.identity(),
        parsed.common.set.as_deref(),
        err,
    ) {
        Ok(r) => r,
        Err(code) => return code,
    };

    if parsed.json_mode {
        match serde_json::to_string(&report) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                let _ = writeln!(err, "envs: failed encoding catalog inspect JSON: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                let _ = writeln!(err, "envs: failed encoding catalog inspect output: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

fn build_inspect_report(
    session: &Session,
    trust: &envs_store::TrustStore,
    env: &Env,
    identity: &envs_crypto::identity::Identity,
    set_filter: Option<&str>,
    err: &mut impl Write,
) -> Result<CatalogInspectReport, ExitCode> {
    let state = session.state();
    let catalog_id = format_uuid(&state.catalog_id);
    let keys = session
        .keys(Unlock::Identity(identity))
        .map_err(|e| report_read_error(err, &e))?;

    let hub = match check_hub_sync(session, trust, identity, None) {
        HubSyncCheck::InSync { origin, head_seq } => HubInspect {
            origin: Some(origin),
            sync_state: "in-sync".to_owned(),
            remote_head_seq: Some(head_seq),
        },
        HubSyncCheck::PendingPush {
            origin, remote_seq, ..
        } => HubInspect {
            origin: Some(origin),
            sync_state: "pending-push".to_owned(),
            remote_head_seq: Some(remote_seq),
        },
        HubSyncCheck::Behind {
            origin, remote_seq, ..
        } => HubInspect {
            origin: Some(origin),
            sync_state: "behind".to_owned(),
            remote_head_seq: Some(remote_seq),
        },
        HubSyncCheck::Diverged {
            origin, remote_seq, ..
        } => HubInspect {
            origin: Some(origin),
            sync_state: "diverged".to_owned(),
            remote_head_seq: Some(remote_seq),
        },
        HubSyncCheck::Unlinked => HubInspect {
            origin: None,
            sync_state: "unknown".to_owned(),
            remote_head_seq: None,
        },
        HubSyncCheck::Unknown { origin } => HubInspect {
            origin,
            sync_state: "unknown".to_owned(),
            remote_head_seq: None,
        },
    };

    let sets = collect_sets(session, state, &keys, set_filter, err)?;
    let members = collect_members(state);
    let push_targets = collect_push_targets(env, set_filter, err)?;

    Ok(CatalogInspectReport {
        schema_version: "envs.catalog.inspect.v1",
        catalog_id,
        head_seq: state.head_seq(),
        hub,
        sets,
        members,
        push_targets,
    })
}

fn collect_sets(
    session: &Session,
    state: &CatalogState,
    keys: &Keys<'_>,
    set_filter: Option<&str>,
    err: &mut impl Write,
) -> Result<Vec<SetInspect>, ExitCode> {
    let mut sets = Vec::new();
    for set in state.sets.values() {
        if let Some(target_name) = set_filter
            && set.name != target_name
        {
            continue;
        }
        let mut granted: BTreeSet<String> = BTreeSet::new();
        for (fp, id_rec) in &state.identities {
            if id_rec.role.is_some() && state.holds(fp, &set.id) {
                granted.insert(fp.clone());
            }
        }
        let key_items = if keys.dek(&set.id, set.epoch()).is_ok() {
            collect_set_key_metadata(session, state, keys, &set.id, err)?
        } else {
            Vec::new()
        };
        sets.push(SetInspect {
            set_id: format_uuid(&set.id),
            set_name: set.name.clone(),
            key_count: key_items.len(),
            keys: key_items,
            granted_fingerprints: granted.into_iter().collect(),
        });
    }
    sets.sort_by(|a, b| a.set_name.cmp(&b.set_name));
    Ok(sets)
}

fn collect_set_key_metadata(
    session: &Session,
    state: &CatalogState,
    keys: &Keys<'_>,
    set_id: &[u8; 16],
    err: &mut impl Write,
) -> Result<Vec<KeyInspect>, ExitCode> {
    let mut out = Vec::new();
    for secret in state.secrets.values() {
        if secret.set_id != *set_id || !secret.is_live() {
            continue;
        }
        let alias_map = aliases(state, keys, secret).map_err(|e| report_read_error(err, &e))?;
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
        let payload = open_version(state, session.catalog(), keys, secret, ver_num)
            .map_err(|e| report_read_error(err, &e))?;
        let name = payload.name;
        drop(payload.value);
        out.push(KeyInspect {
            name,
            version: ver_num,
            enabled: ver_rec.state == State::Enabled,
            expires_at: ver_rec.expires_at.clone(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn collect_members(state: &CatalogState) -> Vec<MemberInspect> {
    let mut out: Vec<MemberInspect> = state
        .identities
        .values()
        .map(|rec| {
            let role_str = match rec.role {
                Some(Role::Owner) => "owner",
                Some(Role::Writer) => "writer",
                Some(Role::Reader) => "reader",
                None => "removed",
            };
            MemberInspect {
                fingerprint: rec.fingerprint.clone(),
                role: role_str.to_owned(),
                label: rec.label.clone(),
                active: rec.role.is_some(),
            }
        })
        .collect();
    out.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    out
}

fn collect_push_targets(
    env: &Env,
    set_filter: Option<&str>,
    err: &mut impl Write,
) -> Result<Vec<PushTargetInspect>, ExitCode> {
    let StateDir::Found(dir) = &env.state_dir else {
        return Ok(Vec::new());
    };
    let ledger_path = dir.join("push-ledger.sqlite");
    if !ledger_path.exists() {
        return Ok(Vec::new());
    }
    let ledger = PushLedger::open(&ledger_path).map_err(|e| report_store_error(err, &e))?;
    let summaries = ledger
        .summarize_targets()
        .map_err(|e| report_store_error(err, &e))?;
    Ok(summaries
        .into_iter()
        .filter(|s| set_filter.is_none_or(|f| s.scope == f))
        .map(|s| PushTargetInspect {
            target_id: s.target_id,
            connector_name: s.connector_name,
            scope: s.scope,
            key_count: s.key_count,
            last_pushed_at: s.last_pushed_at,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fs::{self, DirBuilder};
    use std::process::ExitCode;

    use envs_crypto::identity::Identity;
    use envs_store::{PushLedger, PushLedgerEntry, PutOptions, Session, TrustStore};
    use zeroize::Zeroizing;

    use crate::args::{self, Env};
    use crate::state::StateDir;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "envs-cli-inspect-{tag}-{}",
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

    #[test]
    fn catalog_inspect_emits_schema_without_leaking_secrets() {
        let root = temp_dir("v1");
        let state_dir = root.join("state");
        #[allow(unused_mut)]
        let mut db = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(&state_dir).unwrap();

        let id = Identity::generate().unwrap();
        let id_path = root.join("owner.json");
        let plain_bytes = envs_crypto::identity_file::encode_plain(&id);
        envs_crypto::identity_file::save(&id_path, &plain_bytes, true).unwrap();

        let cat_path = root.join("catalog.v5.sqlite");
        let trust = TrustStore::new(&state_dir.join("trust")).unwrap();
        let mut session = Session::create(&cat_path, &id, "owner", trust).unwrap();
        session
            .set_create(&id, "ci-readonly-npm", &[id.fingerprint().as_str()])
            .unwrap();
        let sentinel = "SUPER_SECRET_SENTINEL_DO_NOT_LEAK_987654";
        session
            .version_put(
                &id,
                "ci-readonly-npm",
                "NPM_TOKEN_READONLY",
                sentinel.as_bytes(),
                &PutOptions::default(),
            )
            .unwrap();

        let mut ledger = PushLedger::open(&state_dir.join("push-ledger.sqlite")).unwrap();
        ledger
            .record_push(&[PushLedgerEntry {
                target_id: "cloudflare-workers:acc/bot".to_owned(),
                connector_name: "cloudflare-workers".to_owned(),
                connector_digest: format!("sha256:{}", "a".repeat(64)),
                scope: "ci-readonly-npm".to_owned(),
                secret_name: "NPM_TOKEN_READONLY".to_owned(),
                version_id: 1,
                keyed_digest: "hmac-sha256:abc".to_owned(),
                pushed_at: "2026-12-21T23:00:00.000Z".to_owned(),
            }])
            .unwrap();

        let env = Env {
            state_dir: StateDir::Found(state_dir),
            ..Env::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut input = &b""[..];
        let code = args::run(
            [
                "catalog",
                "inspect",
                "--catalog",
                cat_path.to_str().unwrap(),
                "--identity",
                id_path.to_str().unwrap(),
                "--force-plain",
                "--json",
            ]
            .into_iter()
            .map(str::to_owned),
            &env,
            &mut input,
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={}",
            String::from_utf8_lossy(&err)
        );
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(sentinel));
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["schema_version"], "envs.catalog.inspect.v1");
        assert_eq!(parsed["hub"]["sync_state"], "unknown");
        assert_eq!(parsed["sets"][0]["set_name"], "ci-readonly-npm");
        assert_eq!(parsed["sets"][0]["keys"][0]["name"], "NPM_TOKEN_READONLY");
        assert_eq!(parsed["sets"][0]["keys"][0]["version"], 1);
        assert_eq!(parsed["push_targets"][0]["scope"], "ci-readonly-npm");
        let _ = Zeroizing::new(sentinel.to_owned());
        let _ = fs::remove_dir_all(&root);
    }
}
