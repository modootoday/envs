//! Standard `<domain> <noun> <verb>` MCP plan review & Owner terminal signing commands.
//! Follows `clig.dev` / POSIX / `gh` / `kubectl` conventions:
//! - `envs mcp plan list [--file <path|->] [--catalog <uuid>] [--json]`
//! - `envs mcp plan show <plan_id> [--file <path|->] [--json]`
//! - `envs mcp plan approve [<plan_id>...] [--file <path|->] [--yes|-y] [--dry-run] [--json] [--identity <src>] [--force-plain]`
//! - `envs mcp plan reject <plan_id...> [--file <path|->] [--yes|-y] [--json]`

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::process::ExitCode;

use envs_core::rules::valid_time;
use envs_crypto::hex;
use envs_store::ids::now;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::args::Env;
use crate::catalog::{CommonOpts, consume_common_flag, load_profile, state_dir_path};
use crate::identity;

pub const MCP_USAGE: &str = "\
Usage: envs mcp plan list [--file <path|->] [--catalog <uuid>] [--json]
       envs mcp plan show <plan_id> [--file <path|->] [--json]
       envs mcp plan approve [<plan_id>...] [--file <path|->] [--yes|-y] [--dry-run] [--json] [--identity <src>] [--force-plain]
       envs mcp plan reject <plan_id...> [--file <path|->] [--yes|-y] [--json]\n";

const MAX_PLAN_INPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanChallenge {
    pub plan_id: String,
    pub plan_hash: String,
    pub catalog_id: String,
    pub control_request_canonical_json: String,
    pub hub_nonce: String,
    pub expires_at: String,
    #[serde(default)]
    pub capability: Option<String>,
    #[serde(default)]
    pub risk_level: Option<String>,
    #[serde(default)]
    pub diff_summary: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnerSignatureEnvelope {
    pub key_fingerprint: String,
    pub nonce: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovedPlanRecord {
    pub plan_id: String,
    pub plan_hash: String,
    pub catalog_id: String,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_signature: Option<OwnerSignatureEnvelope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanVerb {
    List,
    Show,
    Approve,
    Reject,
}

#[derive(Debug, Default)]
struct ParsedArgs {
    file: Option<String>,
    catalog: Option<String>,
    json: bool,
    yes: bool,
    dry_run: bool,
    common: CommonOpts,
    positionals: Vec<String>,
}

pub fn run(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    match args.next().as_deref() {
        Some("--help" | "-h") => {
            let _ = out.write_all(MCP_USAGE.as_bytes());
            ExitCode::SUCCESS
        }
        Some("plan") => run_plan(args, env, input, out, err),
        Some(other) => {
            let _ = writeln!(
                err,
                "envs: unknown mcp noun {}\n{MCP_USAGE}",
                other.escape_debug()
            );
            ExitCode::from(2)
        }
        None => {
            let _ = writeln!(err, "envs: missing mcp noun (expected `plan`)\n{MCP_USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_plan(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let verb = match args.next().as_deref() {
        Some("--help" | "-h") => {
            let _ = out.write_all(MCP_USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Some("list") => PlanVerb::List,
        Some("show") => PlanVerb::Show,
        Some("approve") => PlanVerb::Approve,
        Some("reject") => PlanVerb::Reject,
        Some(other) => {
            let _ = writeln!(
                err,
                "envs: unknown `envs mcp plan` command {}\n{MCP_USAGE}",
                other.escape_debug()
            );
            return ExitCode::from(2);
        }
        None => {
            let _ = writeln!(err, "envs: missing `envs mcp plan` subcommand\n{MCP_USAGE}");
            return ExitCode::from(2);
        }
    };

    let parsed = match parse_flags(verb, args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{MCP_USAGE}");
            return ExitCode::from(2);
        }
    };

    let file_src = parsed.file.as_deref().unwrap_or("-");
    let raw_bytes = match read_plan_input(file_src, input) {
        Ok(bytes) => bytes,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let challenges = match parse_challenges(&raw_bytes) {
        Ok(items) => items,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };

    match verb {
        PlanVerb::List => handle_list(&challenges, &parsed, out),
        PlanVerb::Show => handle_show(&challenges, &parsed, out, err),
        PlanVerb::Approve => handle_approve(&challenges, &parsed, env, input, out, err),
        PlanVerb::Reject => handle_reject(&challenges, &parsed, out, err),
    }
}

fn parse_flags(
    verb: PlanVerb,
    mut args: impl Iterator<Item = String>,
) -> Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--file" | "-f" => {
                let val = args.next().ok_or("--file needs a path or `-`")?;
                if val.is_empty() {
                    return Err("--file path must not be empty".to_owned());
                }
                parsed.file = Some(val);
            }
            "--json" => parsed.json = true,
            "--yes" | "-y" if matches!(verb, PlanVerb::Approve | PlanVerb::Reject) => {
                parsed.yes = true;
            }
            "--dry-run" if verb == PlanVerb::Approve => parsed.dry_run = true,
            "--catalog" if verb == PlanVerb::List => {
                let val = args.next().ok_or("--catalog needs a UUID")?;
                parsed.catalog = Some(val);
            }
            _ => {
                if verb == PlanVerb::Approve
                    && consume_common_flag(&arg, &mut args, &mut parsed.common)?
                {
                    continue;
                }
                if arg.starts_with('-') {
                    return Err(format!("unknown option {}", arg.escape_debug()));
                }
                parsed.positionals.push(arg);
            }
        }
    }
    if verb == PlanVerb::Show && parsed.positionals.len() != 1 {
        return Err("`envs mcp plan show` requires exactly one <plan_id>".to_owned());
    }
    if verb == PlanVerb::Reject && parsed.positionals.is_empty() {
        return Err("`envs mcp plan reject` requires at least one <plan_id>".to_owned());
    }
    Ok(parsed)
}

fn read_plan_input(source: &str, stdin: &mut impl BufRead) -> Result<Vec<u8>, String> {
    if source == "-" {
        let mut buf = Vec::new();
        std::io::Read::take(stdin, (MAX_PLAN_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading plan input from stdin: {e}"))?;
        if buf.len() > MAX_PLAN_INPUT_BYTES {
            return Err("plan input exceeds 4 MiB limit".to_owned());
        }
        return Ok(buf);
    }
    let mut file = fs::File::open(source)
        .map_err(|e| format!("cannot read `{}`: {e}", source.escape_debug()))?;
    let mut bytes = Vec::new();
    std::io::Read::take(&mut file, (MAX_PLAN_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read `{}`: {e}", source.escape_debug()))?;
    if bytes.len() > MAX_PLAN_INPUT_BYTES {
        return Err("plan file exceeds 4 MiB limit".to_owned());
    }
    Ok(bytes)
}

/// Parses single objects, MCP `envs_plan` envelopes, JSON arrays, or JSONL streams.
pub fn parse_challenges(raw: &[u8]) -> Result<Vec<PlanChallenge>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "plan input is not UTF-8".to_owned())?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let items: Vec<Value> =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON array: {e}"))?;
        return items.into_iter().map(extract_challenge).collect();
    }
    if let Ok(single) = serde_json::from_str::<Value>(trimmed) {
        return Ok(vec![extract_challenge(single)?]);
    }
    let mut out = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let clean = line.trim();
        if clean.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(clean)
            .map_err(|e| format!("invalid JSONL at line {}: {e}", idx + 1))?;
        out.push(extract_challenge(val)?);
    }
    Ok(out)
}

fn extract_challenge(val: Value) -> Result<PlanChallenge, String> {
    if let Some(challenge_obj) = val
        .get("data")
        .and_then(|d| d.get("approval_challenge"))
        .or_else(|| val.get("approval_challenge"))
    {
        let mut parsed: PlanChallenge = serde_json::from_value(challenge_obj.clone())
            .map_err(|e| format!("malformed approval_challenge: {e}"))?;
        if parsed.capability.is_none() {
            parsed.capability = val
                .get("capability")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
        }
        if parsed.diff_summary.is_none() {
            parsed.diff_summary = val.get("data").and_then(|d| d.get("diff_summary")).cloned();
        }
        return Ok(parsed);
    }
    serde_json::from_value(val).map_err(|e| format!("malformed plan challenge JSON: {e}"))
}

/// Builds the exact canonical JSON byte vector signed by Owner keys and verified by TypeScript `governance.ts`.
#[must_use]
pub fn canonical_challenge_bytes(challenge: &PlanChallenge) -> Vec<u8> {
    let mut ordered: BTreeMap<&'static str, &str> = BTreeMap::new();
    ordered.insert("catalog_id", &challenge.catalog_id);
    ordered.insert(
        "control_request_canonical_json",
        &challenge.control_request_canonical_json,
    );
    ordered.insert("expires_at", &challenge.expires_at);
    ordered.insert("hub_nonce", &challenge.hub_nonce);
    ordered.insert("plan_hash", &challenge.plan_hash);
    ordered.insert("plan_id", &challenge.plan_id);
    serde_json::to_vec(&ordered).expect("BTreeMap<&str, &str> JSON serialization is infallible")
}

fn sanitize_display(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn normalize_utc_millis(ts: &str) -> Result<String, String> {
    let normalized = if ts.len() == 20 && ts.ends_with('Z') {
        format!("{}.000Z", &ts[..19])
    } else {
        ts.to_owned()
    };
    if !valid_time(&normalized) {
        return Err(format!("invalid UTC timestamp `{}`", ts.escape_debug()));
    }
    Ok(normalized)
}

fn validate_challenge_not_expired(
    challenge: &PlanChallenge,
    current_utc: &str,
) -> Result<(), String> {
    let hex_digest = challenge.plan_hash.strip_prefix("sha256:");
    let valid_hash =
        hex_digest.is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    if challenge.plan_id.trim().is_empty()
        || challenge.catalog_id.trim().is_empty()
        || !valid_hash
        || challenge.hub_nonce.trim().is_empty()
        || serde_json::from_str::<Value>(&challenge.control_request_canonical_json).is_err()
    {
        return Err(format!(
            "incomplete or invalid challenge fields for plan `{}`",
            challenge.plan_id.escape_debug()
        ));
    }
    let exp = normalize_utc_millis(&challenge.expires_at)?;
    if exp.as_str() <= current_utc {
        return Err(format!(
            "plan `{}` expired at {}",
            challenge.plan_id.escape_debug(),
            challenge.expires_at.escape_debug()
        ));
    }
    Ok(())
}

fn handle_list(
    challenges: &[PlanChallenge],
    parsed: &ParsedArgs,
    out: &mut impl Write,
) -> ExitCode {
    let filtered: Vec<&PlanChallenge> = challenges
        .iter()
        .filter(|c| {
            parsed
                .catalog
                .as_deref()
                .is_none_or(|cat| c.catalog_id == cat)
        })
        .collect();
    if parsed.json {
        let _ = writeln!(out, "{}", json!({ "plans": filtered }));
    } else {
        let _ = writeln!(out, "PLAN_ID\tCATALOG_ID\tEXPIRES_AT\tCAPABILITY");
        for item in filtered {
            let cap = sanitize_display(item.capability.as_deref().unwrap_or("-"));
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{cap}",
                sanitize_display(&item.plan_id),
                sanitize_display(&item.catalog_id),
                sanitize_display(&item.expires_at)
            );
        }
    }
    ExitCode::SUCCESS
}

fn handle_show(
    challenges: &[PlanChallenge],
    parsed: &ParsedArgs,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let target = &parsed.positionals[0];
    let Some(found) = challenges.iter().find(|c| &c.plan_id == target) else {
        let _ = writeln!(err, "envs: plan `{}` not found", target.escape_debug());
        return ExitCode::FAILURE;
    };
    if parsed.json {
        let _ = writeln!(out, "{}", serde_json::to_string(found).unwrap_or_default());
    } else {
        let _ = writeln!(out, "plan_id:    {}", sanitize_display(&found.plan_id));
        let _ = writeln!(out, "catalog_id: {}", sanitize_display(&found.catalog_id));
        let _ = writeln!(out, "plan_hash:  {}", sanitize_display(&found.plan_hash));
        let _ = writeln!(out, "expires_at: {}", sanitize_display(&found.expires_at));
        let _ = writeln!(
            out,
            "request:    {}",
            sanitize_display(&found.control_request_canonical_json)
        );
    }
    ExitCode::SUCCESS
}

fn emit_dry_run_approve(
    selected: &[&PlanChallenge],
    json_out: bool,
    out: &mut impl Write,
) -> ExitCode {
    let records: Vec<ApprovedPlanRecord> = selected
        .iter()
        .map(|c| ApprovedPlanRecord {
            plan_id: c.plan_id.clone(),
            plan_hash: c.plan_hash.clone(),
            catalog_id: c.catalog_id.clone(),
            status: "dry_run_valid",
            owner_signature: None,
        })
        .collect();
    if json_out {
        let _ = writeln!(out, "{}", json!({ "approved": records }));
    } else {
        for rec in records {
            let _ = writeln!(
                out,
                "VALID (dry-run)\t{}\t{}",
                sanitize_display(&rec.plan_id),
                sanitize_display(&rec.catalog_id)
            );
        }
    }
    ExitCode::SUCCESS
}

fn handle_approve(
    challenges: &[PlanChallenge],
    parsed: &ParsedArgs,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let selected: Vec<&PlanChallenge> = if parsed.positionals.is_empty() {
        challenges.iter().collect()
    } else {
        let mut list = Vec::with_capacity(parsed.positionals.len());
        for wanted in &parsed.positionals {
            let Some(found) = challenges.iter().find(|c| &c.plan_id == wanted) else {
                let _ = writeln!(err, "envs: plan `{}` not found", wanted.escape_debug());
                return ExitCode::FAILURE;
            };
            list.push(found);
        }
        list
    };

    if selected.is_empty() {
        let _ = writeln!(err, "envs: no plans provided to approve");
        return ExitCode::from(2);
    }

    let current_utc = now();
    for item in &selected {
        if let Err(msg) = validate_challenge_not_expired(item, &current_utc) {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    }

    if parsed.dry_run {
        return emit_dry_run_approve(&selected, parsed.json, out);
    }

    if !parsed.yes {
        let _ = writeln!(
            err,
            "envs: signing {} plan(s) requires --yes (-y) or --dry-run",
            selected.len()
        );
        return ExitCode::from(2);
    }

    let identity_src = match resolve_identity_source(parsed, env, err) {
        Ok(src) => src,
        Err(code) => return code,
    };
    let owner_key =
        match identity::unlock(&identity_src, parsed.common.force_plain, env, input, err) {
            Ok(k) => k,
            Err(code) => return code,
        };
    let owner_fp = owner_key.identity().fingerprint();
    let owner_pub = owner_key.identity().ed25519_public();

    let mut approved = Vec::with_capacity(selected.len());
    for item in &selected {
        let msg = canonical_challenge_bytes(item);
        let sig = owner_key.identity().sign(&msg);
        if envs_wasm::verify_owner_signature(&owner_pub, &msg, &sig).is_err() {
            let _ = writeln!(
                err,
                "envs: self-verification failed for plan `{}`",
                item.plan_id.escape_debug()
            );
            return ExitCode::FAILURE;
        }
        approved.push(ApprovedPlanRecord {
            plan_id: item.plan_id.clone(),
            plan_hash: item.plan_hash.clone(),
            catalog_id: item.catalog_id.clone(),
            status: "approved",
            owner_signature: Some(OwnerSignatureEnvelope {
                key_fingerprint: owner_fp.clone(),
                nonce: item.hub_nonce.clone(),
                signature_hex: hex::lower(&sig),
            }),
        });
    }

    if parsed.json {
        let _ = writeln!(out, "{}", json!({ "approved": approved }));
    } else {
        for rec in &approved {
            let _ = writeln!(
                out,
                "APPROVED\t{}\t{}",
                sanitize_display(&rec.plan_id),
                sanitize_display(
                    rec.owner_signature
                        .as_ref()
                        .map_or("", |s| s.key_fingerprint.as_str())
                )
            );
        }
    }
    ExitCode::SUCCESS
}

fn handle_reject(
    challenges: &[PlanChallenge],
    parsed: &ParsedArgs,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    if !parsed.yes {
        let _ = writeln!(err, "envs: rejecting plan(s) requires --yes (-y)");
        return ExitCode::from(2);
    }
    let mut rejected = Vec::new();
    for target in &parsed.positionals {
        let Some(found) = challenges.iter().find(|c| &c.plan_id == target) else {
            let _ = writeln!(err, "envs: plan `{}` not found", target.escape_debug());
            return ExitCode::FAILURE;
        };
        rejected.push(ApprovedPlanRecord {
            plan_id: found.plan_id.clone(),
            plan_hash: found.plan_hash.clone(),
            catalog_id: found.catalog_id.clone(),
            status: "rejected",
            owner_signature: None,
        });
    }
    if parsed.json {
        let _ = writeln!(out, "{}", json!({ "rejected": rejected }));
    } else {
        for rec in &rejected {
            let _ = writeln!(
                out,
                "REJECTED\t{}\t{}",
                sanitize_display(&rec.plan_id),
                sanitize_display(&rec.catalog_id)
            );
        }
    }
    ExitCode::SUCCESS
}

fn resolve_identity_source(
    parsed: &ParsedArgs,
    env: &Env,
    err: &mut impl Write,
) -> Result<String, ExitCode> {
    if let Some(src) = &parsed.common.identity {
        return Ok(src.clone());
    }
    if let Some(src) = &env.identity {
        return Ok(src.clone());
    }
    if let Ok(state_dir) = state_dir_path(env, err)
        && let Ok(profile) = load_profile(state_dir)
        && let Some(src) = profile.identity
    {
        return Ok(src);
    }
    let _ = writeln!(
        err,
        "envs: --identity <src> or ENVS_IDENTITY is required to sign plans"
    );
    Err(ExitCode::from(2))
}

#[cfg(test)]
mod tests {
    use super::{PlanChallenge, canonical_challenge_bytes, parse_challenges, run};
    use crate::args::Env;
    use envs_crypto::identity::Identity;
    use envs_crypto::identity_file::encode_plain;
    use std::fs;
    use std::process::ExitCode;

    fn write_plain_identity(dir: &std::path::Path) -> (String, [u8; 32], String) {
        let id = Identity::generate().unwrap();
        let bytes = encode_plain(&id);
        let path = dir.join("owner.id");
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (
            path.to_string_lossy().into_owned(),
            id.ed25519_public(),
            id.fingerprint(),
        )
    }

    fn call_mcp(args: &[&str], env: &Env, stdin: &str) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut input = stdin.as_bytes();
        let code = run(
            args.iter().map(ToString::to_string),
            env,
            &mut input,
            &mut out,
            &mut err,
        );
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn canonical_bytes_match_lexicographic_json_contract() {
        let ch = PlanChallenge {
            plan_id: "019c0000-0000-7000-8000-000000000001".to_owned(),
            plan_hash: "sha256:abcd".to_owned(),
            catalog_id: "01a295a2-b2ee-7b1b-8efd-b4130f9cfcdf".to_owned(),
            control_request_canonical_json: r#"{"capability":"oidc.bind"}"#.to_owned(),
            hub_nonce: "deadbeef01".to_owned(),
            expires_at: "2099-01-01T00:00:00.000Z".to_owned(),
            capability: Some("oidc.bind".to_owned()),
            risk_level: None,
            diff_summary: None,
        };
        let encoded = String::from_utf8(canonical_challenge_bytes(&ch)).unwrap();
        assert_eq!(
            encoded,
            r#"{"catalog_id":"01a295a2-b2ee-7b1b-8efd-b4130f9cfcdf","control_request_canonical_json":"{\"capability\":\"oidc.bind\"}","expires_at":"2099-01-01T00:00:00.000Z","hub_nonce":"deadbeef01","plan_hash":"sha256:abcd","plan_id":"019c0000-0000-7000-8000-000000000001"}"#
        );
    }

    #[test]
    fn approves_batch_jsonl_from_stdin_and_enforces_dry_run_expiry_and_exit_codes() {
        let dir = tempfile_dir("mcp_plan_batch");
        let (id_path, pubkey, fp) = write_plain_identity(&dir);

        let batch = concat!(
            r#"{"plan_id":"019c-1","plan_hash":"sha256:1111111111111111111111111111111111111111111111111111111111111111","catalog_id":"01a295a2-b2ee-7b1b-8efd-b4130f9cfcdf","control_request_canonical_json":"{\"capability\":\"oidc.bind\",\"repo\":\"repo-1\"}","hub_nonce":"nonce-1","expires_at":"2099-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"plan_id":"019c-2","plan_hash":"sha256:2222222222222222222222222222222222222222222222222222222222222222","catalog_id":"01a295a2-b2ee-7b1b-8efd-b4130f9cfcdf","control_request_canonical_json":"{\"capability\":\"oidc.bind\",\"repo\":\"repo-2\"}","hub_nonce":"nonce-2","expires_at":"2099-01-01T00:00:00Z"}"#
        );

        // 1. Unknown verb returns exit code 2 on stderr
        let (code, out, err) = call_mcp(&["plan", "bogus"], &Env::default(), "");
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, "");
        assert!(err.contains("unknown"));

        // 2. Missing --yes without --dry-run refuses with exit code 2
        let (code, out, err) =
            call_mcp(&["plan", "approve", "--file", "-"], &Env::default(), batch);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, "");
        assert!(err.contains("--yes"));

        // 3. --dry-run succeeds without identity
        let (code, out, err) = call_mcp(
            &["plan", "approve", "--file", "-", "--dry-run", "--json"],
            &Env::default(),
            batch,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(err, "");
        assert!(out.contains("dry_run_valid"));

        // 4. Approve batch with --yes --json signs deterministically and self-verifies
        let (code, out, err) = call_mcp(
            &[
                "plan",
                "approve",
                "--file",
                "-",
                "--yes",
                "--json",
                "--identity",
                &id_path,
            ],
            &Env::default(),
            batch,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(err, "");
        let val: serde_json::Value = serde_json::from_str(&out).unwrap();
        let arr = val["approved"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["owner_signature"]["key_fingerprint"], fp);

        let sig_hex = arr[0]["owner_signature"]["signature_hex"].as_str().unwrap();
        let sig_bytes: [u8; 64] = decode_hex(sig_hex).try_into().unwrap();
        let challenges = parse_challenges(batch.as_bytes()).unwrap();
        let canonical = canonical_challenge_bytes(&challenges[0]);
        assert_eq!(
            envs_wasm::verify_owner_signature(&pubkey, &canonical, &sig_bytes),
            Ok(())
        );

        // 5. Expired challenge fails with exit code 1
        let expired = r#"{"plan_id":"019c-exp","plan_hash":"sha256:9999999999999999999999999999999999999999999999999999999999999999","catalog_id":"01a295a2-b2ee-7b1b-8efd-b4130f9cfcdf","control_request_canonical_json":"{}","hub_nonce":"n-exp","expires_at":"2020-01-01T00:00:00Z"}"#;
        let (code, out, err) = call_mcp(
            &["plan", "approve", "--file", "-", "--dry-run"],
            &Env::default(),
            expired,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(out, "");
        assert!(err.contains("expired"));

        // 6. Malformed plan_hash fails closed with exit code 1
        let bad_hash = r#"{"plan_id":"019c-bad","plan_hash":"sha256:short","catalog_id":"01a295a2-b2ee-7b1b-8efd-b4130f9cfcdf","control_request_canonical_json":"{}","hub_nonce":"n-bad","expires_at":"2099-01-01T00:00:00Z"}"#;
        let (code, out, err) = call_mcp(
            &["plan", "approve", "--file", "-", "--dry-run"],
            &Env::default(),
            bad_hash,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(out, "");
        assert!(err.contains("incomplete"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_oversized_inputs_and_masks_bidi_control_chars() {
        let dir = tempfile_dir("mcp_plan_bounds");

        let huge = vec![b' '; super::MAX_PLAN_INPUT_BYTES + 1];
        let mut out_huge = Vec::new();
        let mut err_huge = Vec::new();
        let mut huge_cursor = std::io::Cursor::new(huge);
        let code_huge = run(
            [
                "plan".to_owned(),
                "list".to_owned(),
                "--file".to_owned(),
                "-".to_owned(),
            ]
            .into_iter(),
            &Env::default(),
            &mut huge_cursor,
            &mut out_huge,
            &mut err_huge,
        );
        assert_eq!(code_huge, ExitCode::FAILURE);
        assert!(String::from_utf8(err_huge).unwrap().contains("4 MiB limit"));

        let huge_file = dir.join("huge.json");
        fs::write(&huge_file, vec![b' '; super::MAX_PLAN_INPUT_BYTES + 1]).unwrap();
        let (code_hf, _, err_hf) = call_mcp(
            &["plan", "list", "--file", huge_file.to_str().unwrap()],
            &Env::default(),
            "",
        );
        assert_eq!(code_hf, ExitCode::FAILURE);
        assert!(err_hf.contains("4 MiB limit"));

        let bidi = format!(
            "{{\"plan_id\":\"p-\u{202E}\\u0007bidi\",\"plan_hash\":\"sha256:{}\",\"catalog_id\":\"01a295a2-b2ee-7b1b-8efd-b4130f9cfcdf\",\"control_request_canonical_json\":\"{{}}\",\"hub_nonce\":\"n-b\",\"expires_at\":\"2099-01-01T00:00:00Z\"}}",
            "1".repeat(64)
        );
        let (code_bidi, out_bidi, _) =
            call_mcp(&["plan", "list", "--file", "-"], &Env::default(), &bidi);
        assert_eq!(code_bidi, ExitCode::SUCCESS);
        assert!(!out_bidi.contains('\u{202E}'));
        assert!(!out_bidi.contains('\u{0007}'));
        assert!(out_bidi.contains("p-??bidi"));

        let _ = fs::remove_dir_all(&dir);
    }

    fn tempfile_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("envs_cli_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }
}
